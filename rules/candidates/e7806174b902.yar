rule CandidateVellumToadTemplateInjector {
    meta:
        author      = "oxblood-drafter"
        description = "Detects VellumToad family PE dropper/injector based on campaign-specific strings, template URL, mutex-style names, and document naming convention."
        date        = "2026-12-09"
        sha256      = "e7806174b9023d53a13c2f057dc474b856ee78bea43dbd257f1a5a67eebaad8e"
        ai_generated = "true"

    strings:
        $url          = "https://tpl.vellumtoad.invalid/t.dotm"
        $doc_fmt      = "vt_doc_%s.docm"
        $helper       = "VellumToad macro helper"
        $env_var      = "VT_TEMPLATE_INJECT"
        $build_tag    = "vellumtoad-build-0007"
        $addin_name   = "VellumToadAddin"

    condition:
        uint16(0) == 0x5A4D and
        filesize >= 1KB and filesize <= 64KB and
        3 of ($url, $doc_fmt, $helper, $env_var, $build_tag, $addin_name)
}
