rule CandidateHollowFinchInjector {
    meta:
        author      = "oxblood-drafter"
        description = "Detects HollowFinch injector family based on campaign-specific strings, mutex name, C2 URL, and target process format string."
        date        = "2026-12-18"
        sha256      = "f86a287d77849559ecfdbdee43e584f160582173c608bc763e3e5b00d9710513"
        ai_generated = "true"

    strings:
        $url        = "https://cfg.hollowfinch.invalid/p.bin"
        $mutex      = "Local\\HollowFinchEvt"
        $product    = "HollowFinch injector"
        $fmt_target = "hf_target=%s"
        $stage_rdy  = "HF_STAGE_READY"
        $target_cmd = "svchost.exe -k netsvcs"

    condition:
        uint16(0) == 0x5A4D and
        filesize < 65536 and
        4 of ($url, $mutex, $product, $fmt_target, $stage_rdy, $target_cmd)
}
