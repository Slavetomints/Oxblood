//! Harmless synthetic PE "families" for exercising the Oxblood pipeline.
//!
//! Each sample is a structurally valid PE32+ file assembled byte by byte. Its
//! entire code section is `xor eax, eax; ret`. Everything that makes it look
//! like a malware family is inert data: marker strings, a fake mutex name,
//! fake C2 hosts under the reserved `.invalid` TLD, an import table that names
//! suspicious-looking APIs, and a random "config" blob.
//!
//! Variants of one family share the markers and differ in build ID, timestamp,
//! and config bytes, so every variant has a distinct hash while a good rule
//! still generalises across the family.

/// One synthetic family.
#[derive(Debug, Clone, Copy)]
pub struct Family {
    pub name: &'static str,
    /// ASCII strings shared by every variant.
    pub markers: &'static [&'static str],
    /// UTF-16LE strings shared by every variant.
    pub wide_markers: &'static [&'static str],
    /// `(dll, functions)` written into a real import directory.
    pub imports: &'static [(&'static str, &'static [&'static str])],
}

pub const FAMILIES: &[Family] = &[
    Family {
        name: "copperjackal",
        markers: &[
            "CopperJackal loader v2",
            "Global\\CJ_9f3a_mutex",
            "https://cdn.copperjackal.invalid/gate.php?id=%s",
            "cj_stage2.tmp",
            "User-Agent: CJ-Agent/2.1",
        ],
        wide_markers: &["Software\\CopperJackal\\Config"],
        imports: &[
            (
                "KERNEL32.dll",
                &["CreateMutexA", "VirtualAlloc", "WriteFile", "ExitProcess"],
            ),
            ("WININET.dll", &["InternetOpenA", "InternetReadFile"]),
        ],
    },
    Family {
        name: "velvetheron",
        markers: &[
            "VelvetHeron::Beacon",
            "vh_campaign=%d&host=%s",
            "tcp://relay.velvetheron.invalid:8443",
            "C:\\ProgramData\\vheron\\cache.dat",
            "heron-pipe-7c21",
        ],
        wide_markers: &["\\\\.\\pipe\\heron-pipe-7c21"],
        imports: &[
            (
                "KERNEL32.dll",
                &["CreateNamedPipeW", "CreateFileW", "Sleep", "ExitProcess"],
            ),
            ("WS2_32.dll", &["WSAStartup", "connect", "send", "recv"]),
            ("ADVAPI32.dll", &["RegSetValueExW"]),
        ],
    },
    Family {
        name: "ashenmoth",
        markers: &[
            "AshenMoth stealer build",
            "moth_exfil_%s.zip",
            "https://drop.ashenmoth.invalid/upload",
            "Login Data",
            "cmd /c del /q %s",
        ],
        wide_markers: &["AshenMothWndClass"],
        imports: &[
            (
                "KERNEL32.dll",
                &["FindFirstFileW", "ReadFile", "DeleteFileW", "ExitProcess"],
            ),
            ("CRYPT32.dll", &["CryptUnprotectData"]),
            ("WINHTTP.dll", &["WinHttpOpen", "WinHttpSendRequest"]),
        ],
    },
    Family {
        name: "ironwren",
        markers: &[
            "IronWren dropper 1.4",
            "wren_task_%08x",
            "https://api.ironwren.invalid/checkin",
            "%TEMP%\\iwren_payload.bin",
            "schtasks /create /tn WrenUpdate",
        ],
        wide_markers: &["Local\\IronWrenInstance"],
        imports: &[
            (
                "KERNEL32.dll",
                &["CreateProcessW", "GetTempPathW", "WriteFile", "ExitProcess"],
            ),
            ("URLMON.dll", &["URLDownloadToFileW"]),
        ],
    },
    Family {
        name: "saltmantis",
        markers: &[
            "SaltMantis keylog module",
            "mantis_keys_%s.log",
            "ftp://store.saltmantis.invalid/in",
            "[SM-HOOK] installed",
            "sm_session=%s;slot=%d",
        ],
        wide_markers: &["SaltMantisHiddenWindow"],
        imports: &[
            (
                "KERNEL32.dll",
                &[
                    "GetModuleHandleW",
                    "CreateFileW",
                    "WriteFile",
                    "ExitProcess",
                ],
            ),
            (
                "USER32.dll",
                &[
                    "SetWindowsHookExW",
                    "GetAsyncKeyState",
                    "GetForegroundWindow",
                ],
            ),
        ],
    },
    Family {
        name: "duskviper",
        markers: &[
            "DuskViper RAT 3.2",
            "dv_cmd_%04x",
            "https://c2.duskviper.invalid/poll",
            "Global\\DV_7731_lock",
            "dv-shell>",
        ],
        wide_markers: &["Software\\DuskViper\\Run"],
        imports: &[
            (
                "KERNEL32.dll",
                &[
                    "CreatePipe",
                    "CreateProcessA",
                    "PeekNamedPipe",
                    "ExitProcess",
                ],
            ),
            ("WS2_32.dll", &["socket", "connect", "recv"]),
        ],
    },
    Family {
        name: "glassorca",
        markers: &[
            "GlassOrca wiper",
            "go_wipe_pass=%d",
            "\\\\.\\PhysicalDrive%d",
            "https://beacon.glassorca.invalid/done",
            "ORCA-KILL-SWITCH",
        ],
        wide_markers: &["GlassOrcaService"],
        imports: &[
            (
                "KERNEL32.dll",
                &["CreateFileW", "DeviceIoControl", "WriteFile", "ExitProcess"],
            ),
            ("ADVAPI32.dll", &["OpenSCManagerW", "CreateServiceW"]),
        ],
    },
    Family {
        name: "hollowfinch",
        markers: &[
            "HollowFinch injector",
            "hf_target=%s",
            "svchost.exe -k netsvcs",
            "https://cfg.hollowfinch.invalid/p.bin",
            "HF_STAGE_READY",
        ],
        wide_markers: &["Local\\HollowFinchEvt"],
        imports: &[(
            "KERNEL32.dll",
            &[
                "OpenProcess",
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
            ],
        )],
    },
    Family {
        name: "jadecobra",
        markers: &[
            "JadeCobra locker",
            "README_JADE.txt",
            ".jadecobra",
            "https://pay.jadecobra.invalid/%s",
            "vssadmin delete shadows /all /quiet",
        ],
        wide_markers: &["JadeCobraMutex"],
        imports: &[
            (
                "KERNEL32.dll",
                &[
                    "FindFirstFileW",
                    "FindNextFileW",
                    "MoveFileExW",
                    "ExitProcess",
                ],
            ),
            ("ADVAPI32.dll", &["CryptAcquireContextW", "CryptGenRandom"]),
        ],
    },
    Family {
        name: "kilnrat",
        markers: &[
            "KilnRat miner 0.9",
            "stratum+tcp://pool.kilnrat.invalid:3333",
            "kr_worker_%s",
            "--donate-level 0",
            "KILN_THREADS=%d",
        ],
        wide_markers: &["KilnRatTray"],
        imports: &[
            (
                "KERNEL32.dll",
                &["GetSystemInfo", "CreateThread", "Sleep", "ExitProcess"],
            ),
            ("USER32.dll", &["GetLastInputInfo"]),
        ],
    },
    Family {
        name: "lumenwasp",
        markers: &[
            "LumenWasp grabber",
            "wasp_wallets.zip",
            "https://up.lumenwasp.invalid/w",
            "Local State",
            "wallet.dat",
        ],
        wide_markers: &["LumenWaspHidden"],
        imports: &[
            (
                "KERNEL32.dll",
                &[
                    "GetEnvironmentVariableW",
                    "ReadFile",
                    "CloseHandle",
                    "ExitProcess",
                ],
            ),
            ("CRYPT32.dll", &["CryptUnprotectData"]),
        ],
    },
    Family {
        name: "mirebat",
        markers: &[
            "MireBat backdoor",
            "mb_sleep=%u",
            "https://news.mirebat.invalid/feed.xml",
            "mirebat_id.dat",
            "MB-ACK",
        ],
        wide_markers: &["Software\\Classes\\MireBat"],
        imports: &[
            (
                "KERNEL32.dll",
                &["GetComputerNameW", "Sleep", "CreateFileW", "ExitProcess"],
            ),
            (
                "WINHTTP.dll",
                &["WinHttpOpen", "WinHttpConnect", "WinHttpReadData"],
            ),
        ],
    },
    Family {
        name: "nettleox",
        markers: &[
            "NettleOx spreader",
            "\\\\%s\\ADMIN$\\nox.exe",
            "nox_scan_%d.%d.%d.%d",
            "https://seed.nettleox.invalid/peers",
            "NOX_SPREAD_DONE",
        ],
        wide_markers: &["NettleOxPeer"],
        imports: &[
            (
                "KERNEL32.dll",
                &["CopyFileW", "GetTickCount", "Sleep", "ExitProcess"],
            ),
            ("MPR.dll", &["WNetAddConnection2W"]),
            ("NETAPI32.dll", &["NetShareEnum"]),
        ],
    },
    Family {
        name: "opalshrike",
        markers: &[
            "OpalShrike fetcher",
            "https://files.opalshrike.invalid/s2.dat",
            "os_tmp_%u.dll",
            "rundll32.exe %s,Start",
            "SHRIKE-OK",
        ],
        wide_markers: &["OpalShrikeOnce"],
        imports: &[
            (
                "KERNEL32.dll",
                &["GetTempPathA", "WinExec", "DeleteFileA", "ExitProcess"],
            ),
            ("URLMON.dll", &["URLDownloadToFileA"]),
        ],
    },
    Family {
        name: "pitchlynx",
        markers: &[
            "PitchLynx capture",
            "lynx_shot_%lu.bmp",
            "https://img.pitchlynx.invalid/u",
            "PL_INTERVAL=%d",
            "lynx-capture-v1",
        ],
        wide_markers: &["PitchLynxWnd"],
        imports: &[
            ("USER32.dll", &["GetDC", "GetSystemMetrics", "ReleaseDC"]),
            (
                "GDI32.dll",
                &["BitBlt", "CreateCompatibleDC", "CreateCompatibleBitmap"],
            ),
        ],
    },
    Family {
        name: "quartzeel",
        markers: &[
            "QuartzEel socks",
            "qe_relay=%s:%u",
            "tcp://hub.quartzeel.invalid:1080",
            "QE-HELLO",
            "eel_session_%08x",
        ],
        wide_markers: &["QuartzEelSvc"],
        imports: &[
            (
                "KERNEL32.dll",
                &["CreateThread", "WaitForSingleObject", "ExitProcess"],
            ),
            ("WS2_32.dll", &["bind", "listen", "accept", "select"]),
        ],
    },
    Family {
        name: "rustgecko",
        markers: &[
            "RustGecko loader",
            "rg_blob_key=%s",
            "https://cdn.rustgecko.invalid/b64",
            "RG_XOR_7F",
            "gecko_loader_ok",
        ],
        wide_markers: &["Local\\RustGeckoMx"],
        imports: &[
            (
                "KERNEL32.dll",
                &[
                    "VirtualAlloc",
                    "VirtualProtect",
                    "CreateThread",
                    "ExitProcess",
                ],
            ),
            ("CRYPT32.dll", &["CryptStringToBinaryA"]),
        ],
    },
    Family {
        name: "slatecrow",
        markers: &[
            "SlateCrow clipper",
            "crow_addr_btc=%s",
            "https://cfg.slatecrow.invalid/a.json",
            "bc1qslatecrowexample",
            "CROW_CLIP_ON",
        ],
        wide_markers: &["SlateCrowClip"],
        imports: &[
            (
                "USER32.dll",
                &[
                    "OpenClipboard",
                    "GetClipboardData",
                    "SetClipboardData",
                    "CloseClipboard",
                ],
            ),
            (
                "KERNEL32.dll",
                &["GlobalLock", "GlobalUnlock", "ExitProcess"],
            ),
        ],
    },
    Family {
        name: "tallowmink",
        markers: &[
            "TallowMink bot",
            "tm_irc_nick=%s",
            "irc://chat.tallowmink.invalid:6667",
            "#mink-ops",
            "PRIVMSG %s :ready",
        ],
        wide_markers: &["TallowMinkNick"],
        imports: &[
            ("KERNEL32.dll", &["GetVersionExW", "Sleep", "ExitProcess"]),
            ("WS2_32.dll", &["gethostbyname", "connect", "send", "recv"]),
        ],
    },
    Family {
        name: "umberhare",
        markers: &[
            "UmberHare dropper",
            "uh_res_%d.bin",
            "https://drop.umberhare.invalid/pkg",
            "reg add HKCU\\Software\\UH /v k",
            "HARE_DROPPED",
        ],
        wide_markers: &["UmberHareDone"],
        imports: &[
            (
                "KERNEL32.dll",
                &[
                    "FindResourceW",
                    "LoadResource",
                    "SizeofResource",
                    "WriteFile",
                ],
            ),
            ("SHELL32.dll", &["ShellExecuteW"]),
        ],
    },
    Family {
        name: "vellumtoad",
        markers: &[
            "VellumToad macro helper",
            "vt_doc_%s.docm",
            "https://tpl.vellumtoad.invalid/t.dotm",
            "AutoOpen",
            "VT_TEMPLATE_INJECT",
        ],
        wide_markers: &["VellumToadAddin"],
        imports: &[
            (
                "KERNEL32.dll",
                &["GetModuleFileNameW", "CreateFileW", "ExitProcess"],
            ),
            ("OLE32.dll", &["CoInitialize", "CoCreateInstance"]),
        ],
    },
    Family {
        name: "wickerhawk",
        markers: &[
            "WickerHawk monitor",
            "wh_audio_%u.wav",
            "https://sync.wickerhawk.invalid/m",
            "WH_MIC_ON",
            "hawk-session",
        ],
        wide_markers: &["WickerHawkMon"],
        imports: &[
            ("WINMM.dll", &["waveInOpen", "waveInStart", "waveInClose"]),
            ("KERNEL32.dll", &["CreateFileW", "WriteFile", "ExitProcess"]),
        ],
    },
    Family {
        name: "yarrowmole",
        markers: &[
            "YarrowMole installer",
            "\\\\.\\PhysicalDrive0",
            "ym_mbr_backup.bin",
            "https://ping.yarrowmole.invalid/i",
            "MOLE_STAGE_%d",
        ],
        wide_markers: &["YarrowMoleBoot"],
        imports: &[
            (
                "KERNEL32.dll",
                &["CreateFileA", "ReadFile", "SetFilePointer", "ExitProcess"],
            ),
            (
                "ADVAPI32.dll",
                &["AdjustTokenPrivileges", "LookupPrivilegeValueA"],
            ),
        ],
    },
    Family {
        name: "zincmarten",
        markers: &[
            "ZincMarten exfil",
            "zm_chunk_%03d.part",
            "https://store.zincmarten.invalid/put",
            "ZM-UPLOAD-COMPLETE",
            "zinc_marten_cfg",
        ],
        wide_markers: &["ZincMartenQueue"],
        imports: &[
            (
                "KERNEL32.dll",
                &["FindFirstFileW", "ReadFile", "GetFileSizeEx", "ExitProcess"],
            ),
            (
                "WININET.dll",
                &["InternetOpenW", "HttpOpenRequestW", "HttpSendRequestW"],
            ),
        ],
    },
    Family {
        name: "brinekite",
        markers: &[
            "BrineKite persist",
            "schtasks /create /sc onlogon /tn BrineKite",
            "bk_payload_path=%s",
            "https://cfg.brinekite.invalid/k",
            "KITE_PERSIST_OK",
        ],
        wide_markers: &["Software\\Microsoft\\Windows\\CurrentVersion\\Run\\BrineKite"],
        imports: &[
            (
                "ADVAPI32.dll",
                &["RegCreateKeyExW", "RegSetValueExW", "RegCloseKey"],
            ),
            ("KERNEL32.dll", &["GetModuleFileNameW", "ExitProcess"]),
        ],
    },
];

/// Look a family up by name.
#[must_use]
pub fn family(name: &str) -> Option<&'static Family> {
    FAMILIES.iter().find(|f| f.name == name)
}

const FILE_ALIGN: usize = 0x200;
const SECTION_ALIGN: u32 = 0x1000;
const IMAGE_BASE: u64 = 0x1_4000_0000;
const HEADERS_SIZE: usize = 0x200;
const OPTIONAL_HEADER_SIZE: u16 = 240;
const CONFIG_BLOB_LEN: usize = 512;

struct Section {
    name: &'static [u8; 8],
    data: Vec<u8>,
    characteristics: u32,
}

/// Build variant `variant` of `family`. Deterministic: the same arguments
/// always produce the same bytes.
///
/// # Panics
///
/// Only if a family definition is too large to fit a 32-bit PE field, which
/// the built-in families are not.
#[must_use]
pub fn build(family: &Family, variant: u32) -> Vec<u8> {
    // xor eax, eax; ret
    let text = vec![0x31, 0xc0, 0xc3];
    let text_rva = SECTION_ALIGN;
    let rdata_rva = text_rva + align_u32(u32_of(text.len()), SECTION_ALIGN);

    let (mut rdata, import_dir_size) = import_table(family.imports, rdata_rva);
    let seed = fnv1a(family.name.as_bytes());
    for marker in family.markers {
        put_cstr(&mut rdata, marker);
    }
    put_cstr(&mut rdata, &format!("{}-build-{variant:04}", family.name));
    // Padding, so the last ASCII byte and its NUL don't read as a UTF-16 unit.
    rdata.extend_from_slice(&[0; 4]);
    for marker in family.wide_markers {
        for unit in marker.encode_utf16() {
            rdata.extend_from_slice(&unit.to_le_bytes());
        }
        rdata.extend_from_slice(&[0, 0]);
    }

    let data = config_blob(seed, variant);

    let sections = [
        Section {
            name: b".text\0\0\0",
            data: text,
            characteristics: 0x6000_0020, // code, execute, read
        },
        Section {
            name: b".rdata\0\0",
            data: rdata,
            characteristics: 0x4000_0040, // initialized data, read
        },
        Section {
            name: b".data\0\0\0",
            data,
            characteristics: 0xc000_0040, // initialized data, read, write
        },
    ];

    // Lay sections out in the file and in memory.
    let mut layout = Vec::new(); // (rva, raw_offset, raw_size)
    let (mut rva, mut raw) = (text_rva, HEADERS_SIZE);
    for s in &sections {
        let raw_size = align(s.data.len(), FILE_ALIGN);
        layout.push((rva, raw, raw_size));
        rva += align_u32(u32_of(s.data.len()), SECTION_ALIGN);
        raw += raw_size;
    }
    let size_of_image = rva;
    assert_eq!(layout[1].0, rdata_rva, "import RVAs assume this layout");

    let mut out = Vec::with_capacity(raw);

    // DOS header: only e_magic and e_lfanew matter.
    out.extend_from_slice(b"MZ");
    out.resize(0x3c, 0);
    put_u32(&mut out, 0x40);

    // PE signature + COFF header.
    out.extend_from_slice(b"PE\0\0");
    put_u16(&mut out, 0x8664); // x86_64
    put_u16(&mut out, 3); // sections
    put_u32(
        &mut out,
        1_700_000_000 + variant * 86_400 + (seed & 0xffff) as u32,
    );
    put_u32(&mut out, 0); // symbol table
    put_u32(&mut out, 0); // symbols
    put_u16(&mut out, OPTIONAL_HEADER_SIZE);
    put_u16(&mut out, 0x0022); // executable, large address aware

    put_optional_header(&mut out, &layout, size_of_image, import_dir_size);

    // Section table.
    for (s, &(rva, raw_offset, raw_size)) in sections.iter().zip(&layout) {
        out.extend_from_slice(s.name);
        put_u32(&mut out, u32_of(s.data.len())); // virtual size
        put_u32(&mut out, rva);
        put_u32(&mut out, u32_of(raw_size));
        put_u32(&mut out, u32_of(raw_offset));
        out.extend_from_slice(&[0; 12]); // relocations, line numbers
        put_u32(&mut out, s.characteristics);
    }
    assert!(out.len() <= HEADERS_SIZE, "headers overflow");
    out.resize(HEADERS_SIZE, 0);

    for (s, &(_, raw_offset, raw_size)) in sections.iter().zip(&layout) {
        debug_assert_eq!(out.len(), raw_offset);
        out.extend_from_slice(&s.data);
        out.resize(raw_offset + raw_size, 0);
    }
    out
}

/// PE32+ optional header. `layout` is `(rva, raw_offset, raw_size)` for
/// `.text`, `.rdata`, `.data`.
fn put_optional_header(
    out: &mut Vec<u8>,
    layout: &[(u32, usize, usize)],
    size_of_image: u32,
    import_dir_size: u32,
) {
    // Optional header (PE32+).
    put_u16(out, 0x020b);
    out.extend_from_slice(&[14, 0]); // linker version
    put_u32(out, u32_of(layout[0].2)); // size of code
    put_u32(out, u32_of(layout[1].2 + layout[2].2)); // initialized data
    put_u32(out, 0); // uninitialized data
    put_u32(out, SECTION_ALIGN); // entry point
    put_u32(out, SECTION_ALIGN); // base of code
    put_u64(out, IMAGE_BASE);
    put_u32(out, SECTION_ALIGN);
    put_u32(out, u32_of(FILE_ALIGN));
    out.extend_from_slice(&[6, 0, 0, 0]); // OS version 6.0
    out.extend_from_slice(&[0, 0, 0, 0]); // image version
    out.extend_from_slice(&[6, 0, 0, 0]); // subsystem version 6.0
    put_u32(out, 0); // win32 version
    put_u32(out, size_of_image);
    put_u32(out, u32_of(HEADERS_SIZE));
    put_u32(out, 0); // checksum
    put_u16(out, 3); // console subsystem
    put_u16(out, 0x8160); // NX, ASLR, high entropy VA, TS aware
    put_u64(out, 0x10_0000); // stack reserve
    put_u64(out, 0x1000); // stack commit
    put_u64(out, 0x10_0000); // heap reserve
    put_u64(out, 0x1000); // heap commit
    put_u32(out, 0); // loader flags
    put_u32(out, 16); // data directories
    for dir in 0..16 {
        if dir == 1 {
            // Import directory sits at the start of .rdata.
            put_u32(out, layout[1].0);
            put_u32(out, import_dir_size);
        } else {
            put_u64(out, 0);
        }
    }
}

/// "Config": a magic shared by the family, then per-variant random bytes.
fn config_blob(seed: u64, variant: u32) -> Vec<u8> {
    let mut data = seed.to_le_bytes()[..4].to_vec();
    let mut state = seed ^ (u64::from(variant) + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    while data.len() < CONFIG_BLOB_LEN {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        data.extend_from_slice(&state.to_le_bytes());
    }
    data.truncate(CONFIG_BLOB_LEN);
    data
}

/// Serialise an import directory placed at `base_rva`. Returns the bytes and
/// the size of the descriptor array (the data directory size).
fn import_table(imports: &[(&str, &[&str])], base_rva: u32) -> (Vec<u8>, u32) {
    const DESCRIPTOR: usize = 20;
    let descriptors = (imports.len() + 1) * DESCRIPTOR;

    // Pass 1: decide where everything goes.
    let mut offset = descriptors;
    let mut thunks = Vec::new(); // (lookup table, address table)
    for (_, functions) in imports {
        let size = (functions.len() + 1) * 8;
        thunks.push((offset, offset + size));
        offset += 2 * size;
    }
    let mut names = Vec::new(); // (dll name, [hint/name entry])
    for (dll, functions) in imports {
        let mut entries = Vec::new();
        for function in *functions {
            entries.push(offset);
            offset = align(offset + 2 + function.len() + 1, 2);
        }
        names.push((offset, entries));
        offset = align(offset + dll.len() + 1, 2);
    }

    // Pass 2: write it.
    let rva = |offset: usize| base_rva + u32_of(offset);
    let mut out = Vec::with_capacity(offset);
    for (&(lookup, address), (dll_name, _)) in thunks.iter().zip(&names) {
        put_u32(&mut out, rva(lookup));
        put_u32(&mut out, 0); // timestamp
        put_u32(&mut out, 0); // forwarder chain
        put_u32(&mut out, rva(*dll_name));
        put_u32(&mut out, rva(address));
    }
    out.extend_from_slice(&[0; DESCRIPTOR]);
    for (_, entries) in &names {
        // Lookup table and address table are identical on disk.
        for _ in 0..2 {
            for &entry in entries {
                put_u64(&mut out, u64::from(rva(entry)));
            }
            put_u64(&mut out, 0);
        }
    }
    for (dll, functions) in imports {
        for function in *functions {
            put_u16(&mut out, 0); // hint
            put_cstr(&mut out, function);
            out.resize(align(out.len(), 2), 0);
        }
        put_cstr(&mut out, dll);
        out.resize(align(out.len(), 2), 0);
    }
    debug_assert_eq!(out.len(), offset);
    (out, u32_of(descriptors))
}

fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &b| {
        (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn align(n: usize, to: usize) -> usize {
    n.div_ceil(to) * to
}

fn align_u32(n: u32, to: u32) -> u32 {
    n.div_ceil(to) * to
}

fn u32_of(n: usize) -> u32 {
    u32::try_from(n).expect("synthetic PE fields fit in 32 bits")
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_cstr(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxblood_features::{FileType, extract};

    #[test]
    fn every_family_parses_as_a_pe() {
        for fam in FAMILIES {
            let bytes = build(fam, 0);
            let pe = goblin::pe::PE::parse(&bytes).expect(fam.name);
            assert!(pe.is_64);
            assert_eq!(pe.sections.len(), 3);
            assert_eq!(pe.entry, 0x1000);
        }
    }

    #[test]
    fn imports_survive_a_round_trip() {
        for fam in FAMILIES {
            let features = extract(&build(fam, 1));
            let pe = features.pe.expect("pe features");
            assert_eq!(pe.imports.len(), fam.imports.len(), "{}", fam.name);
            for (got, (dll, functions)) in pe.imports.iter().zip(fam.imports) {
                assert_eq!(got.dll, dll.to_ascii_lowercase());
                assert_eq!(got.functions, *functions);
            }
        }
    }

    #[test]
    fn markers_show_up_as_extracted_strings() {
        for fam in FAMILIES {
            let features = extract(&build(fam, 2));
            assert_eq!(features.file_type, FileType::Pe);
            assert!(!features.is_malformed());
            for marker in fam.markers.iter().chain(fam.wide_markers) {
                assert!(
                    features.strings.iter().any(|s| s == marker),
                    "{}: missing {marker:?} in {:?}",
                    fam.name,
                    features.strings
                );
            }
        }
    }

    #[test]
    fn variants_differ_and_builds_are_deterministic() {
        let fam = &FAMILIES[0];
        assert_eq!(build(fam, 3), build(fam, 3));
        assert_ne!(
            extract(&build(fam, 3)).sha256,
            extract(&build(fam, 4)).sha256
        );
    }

    #[test]
    fn config_section_looks_random() {
        let pe = extract(&build(&FAMILIES[0], 0)).pe.unwrap();
        let data = pe.sections.iter().find(|s| s.name == ".data").unwrap();
        assert!(data.entropy > 7.0, "entropy {}", data.entropy);
    }

    #[test]
    fn only_reserved_hostnames() {
        for fam in FAMILIES {
            for marker in fam.markers.iter().filter(|m| m.contains("://")) {
                assert!(marker.contains(".invalid"), "{marker}");
            }
        }
    }
}
