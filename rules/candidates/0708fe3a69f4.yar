rule CandidateGlassOrcaWiper {
    meta:
        author      = "oxblood-drafter"
        description = "Detects GlassOrca wiper family based on campaign-specific strings, C2 URL, mutex/switch names, and service identity"
        date        = "2026-12-09"
        sha256      = "0708fe3a69f44a23da8f2f2d36739267848a69ba9021caf359e0ba287817ed2f"
        ai_generated = "true"

    strings:
        $c2_url        = "https://beacon.glassorca.invalid/done"
        $wiper_name    = "GlassOrca wiper"
        $kill_switch   = "ORCA-KILL-SWITCH"
        $build_tag     = "glassorca-build-0007"
        $service_name  = "GlassOrcaService"
        $wipe_fmt      = "go_wipe_pass=%d"

    condition:
        uint16(0) == 0x5A4D and
        filesize < 64KB and
        4 of ($c2_url, $wiper_name, $kill_switch, $build_tag, $service_name, $wipe_fmt)
}
