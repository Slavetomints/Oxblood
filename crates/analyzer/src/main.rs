//! Oxblood analyzer Lambda.
//!
//! Triggered by `s3:ObjectCreated:*` on the samples bucket. For each object it
//! extracts static features, scans with YARA-X against the live ruleset, and
//! writes one result item to `DynamoDB`. Samples are parsed, never executed.
//!
//! Runs in an isolated VPC whose only routes are the S3 and `DynamoDB` gateway
//! endpoints, so those are the only two services this code may call.

mod scan;

use std::collections::HashMap;
use std::env;
use std::sync::Arc;

use aws_lambda_events::event::s3::{S3Event, S3EventRecord};
use aws_sdk_dynamodb::types::AttributeValue;
use chrono::{SecondsFormat, Utc};
use lambda_runtime::{Error, LambdaEvent, service_fn};
use tokio::sync::RwLock;
use yara_x::Rules;

use crate::scan::Status;

/// Result items expire after this long (`DynamoDB` TTL on `expires_at`).
const RESULT_TTL_DAYS: i64 = 90;

struct App {
    s3: aws_sdk_s3::Client,
    ddb: aws_sdk_dynamodb::Client,
    table: String,
    max_sample_bytes: i64,
    rulesets_bucket: String,
    ruleset_key: String,
    ruleset: RwLock<Arc<Ruleset>>,
}

/// A compiled ruleset and the S3 object version it came from.
struct Ruleset {
    rules: Rules,
    /// S3 version ID (or `ETag` on an unversioned bucket), or `none` when no
    /// ruleset object exists yet.
    version: String,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    lambda_runtime::tracing::init_default_subscriber();

    let config = aws_config::load_from_env().await;
    let s3 = aws_sdk_s3::Client::new(&config);
    let ddb = aws_sdk_dynamodb::Client::new(&config);

    let rulesets_bucket = env::var("RULESETS_BUCKET")?;
    let ruleset_key = env::var("RULESET_KEY").unwrap_or_else(|_| "ruleset.yar".to_owned());
    let ruleset = load_ruleset(&s3, &rulesets_bucket, &ruleset_key).await?;
    tracing::info!(version = ruleset.version, "ruleset loaded");

    let app = App {
        s3,
        ddb,
        table: env::var("RESULTS_TABLE")?,
        max_sample_bytes: env::var("MAX_SAMPLE_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(32 * 1024 * 1024),
        rulesets_bucket,
        ruleset_key,
        ruleset: RwLock::new(Arc::new(ruleset)),
    };
    let app = &app;

    lambda_runtime::run(service_fn(|event: LambdaEvent<S3Event>| async move {
        for record in &event.payload.records {
            app.handle(record).await?;
        }
        Ok::<(), Error>(())
    }))
    .await
}

/// Fetch and compile the ruleset. A missing object is not an error: the
/// pipeline starts with zero rules, and every sample is `UNMATCHED`.
async fn load_ruleset(s3: &aws_sdk_s3::Client, bucket: &str, key: &str) -> Result<Ruleset, Error> {
    match s3.get_object().bucket(bucket).key(key).send().await {
        Ok(out) => {
            let version = object_version(out.version_id(), out.e_tag());
            let body = out.body.collect().await?.into_bytes();
            let rules = scan::compile(std::str::from_utf8(&body)?)?;
            Ok(Ruleset { rules, version })
        }
        Err(e)
            if e.as_service_error()
                .is_some_and(aws_sdk_s3::operation::get_object::GetObjectError::is_no_such_key) =>
        {
            tracing::warn!(bucket, key, "no ruleset found, scanning with zero rules");
            Ok(Ruleset {
                rules: scan::compile("")?,
                version: "none".to_owned(),
            })
        }
        Err(e) => Err(Box::new(aws_sdk_s3::Error::from(e))),
    }
}

fn object_version(version_id: Option<&str>, e_tag: Option<&str>) -> String {
    version_id.or(e_tag).unwrap_or("unversioned").to_owned()
}

impl App {
    /// The ruleset to scan with. One cheap HEAD per invocation checks whether
    /// the rules pipeline has shipped a new version; if so it is loaded before
    /// scanning, so a freshly approved rule applies to the very next sample.
    /// If the check or the reload fails, the previous ruleset keeps working.
    async fn current_ruleset(&self) -> Arc<Ruleset> {
        let loaded = self.ruleset.read().await.clone();
        let head = self
            .s3
            .head_object()
            .bucket(&self.rulesets_bucket)
            .key(&self.ruleset_key)
            .send()
            .await;
        let latest = match &head {
            Ok(out) => object_version(out.version_id(), out.e_tag()),
            // Not found: either no ruleset yet (already "none") or it was
            // removed, in which case keep what we have.
            Err(_) => return loaded,
        };
        if latest == loaded.version {
            return loaded;
        }
        match load_ruleset(&self.s3, &self.rulesets_bucket, &self.ruleset_key).await {
            Ok(fresh) => {
                tracing::info!(
                    from = loaded.version,
                    to = fresh.version,
                    "ruleset reloaded"
                );
                let fresh = Arc::new(fresh);
                *self.ruleset.write().await = fresh.clone();
                fresh
            }
            Err(e) => {
                tracing::error!(error = %e, "ruleset reload failed, keeping previous version");
                loaded
            }
        }
    }

    async fn handle(&self, record: &S3EventRecord) -> Result<(), Error> {
        let bucket = record
            .s3
            .bucket
            .name
            .as_deref()
            .ok_or("event has no bucket")?;
        let object = &record.s3.object;
        // Keys arrive URL-encoded in S3 events.
        let key = object
            .url_decoded_key
            .as_deref()
            .or(object.key.as_deref())
            .ok_or("event has no key")?;
        let ruleset = self.current_ruleset().await;
        let now = Utc::now();
        let scanned_at = now.to_rfc3339_opts(SecondsFormat::Millis, true);

        let mut item = HashMap::from([
            ("sk".to_owned(), s(format!("SCAN#{scanned_at}"))),
            ("scanned_at".to_owned(), s(scanned_at)),
            ("s3_bucket".to_owned(), s(bucket)),
            ("s3_key".to_owned(), s(key)),
            ("ruleset_version".to_owned(), s(&ruleset.version)),
            (
                "expires_at".to_owned(),
                n(now.timestamp() + RESULT_TTL_DAYS * 86_400),
            ),
        ]);

        // Refuse oversized objects before downloading a byte.
        let size = object.size.unwrap_or(0);
        let status = if size > self.max_sample_bytes {
            item.insert("pk".to_owned(), s(format!("OBJECT#{bucket}/{key}")));
            item.insert("size".to_owned(), n(size));
            Status::TooLarge
        } else {
            let data = self
                .s3
                .get_object()
                .bucket(bucket)
                .key(key)
                .send()
                .await
                .map_err(aws_sdk_s3::Error::from)?
                .body
                .collect()
                .await?
                .into_bytes();

            let features = oxblood_features::extract(&data);
            let matches = scan::scan(&ruleset.rules, &data)?;
            let status = Status::decide(&matches, features.is_malformed());

            item.insert("pk".to_owned(), s(format!("SAMPLE#{}", features.sha256)));
            item.insert("sha256".to_owned(), s(&features.sha256));
            item.insert("size".to_owned(), n(features.size));
            item.insert(
                "matches".to_owned(),
                AttributeValue::L(matches.into_iter().map(s).collect()),
            );
            // One JSON string, so stream consumers parse a single attribute.
            item.insert("features".to_owned(), s(serde_json::to_string(&features)?));
            status
        };
        item.insert("status".to_owned(), s(status.as_str()));

        tracing::info!(bucket, key, status = status.as_str(), "scan complete");
        self.ddb
            .put_item()
            .table_name(&self.table)
            .set_item(Some(item))
            .send()
            .await
            .map_err(aws_sdk_dynamodb::Error::from)?;
        Ok(())
    }
}

fn s(value: impl Into<String>) -> AttributeValue {
    AttributeValue::S(value.into())
}

fn n(value: impl Into<i128>) -> AttributeValue {
    AttributeValue::N(value.into().to_string())
}
