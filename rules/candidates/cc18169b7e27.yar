rule CandidateWickerHawkAudioMonitor {
    meta:
        author      = "oxblood-drafter"
        description = "Detects WickerHawk audio surveillance implant based on campaign-specific strings, C2 URL, and mutex/session identifiers."
        date        = "2026-12-09"
        sha256      = "cc18169b7e27ccd57940e95f0beb595195d7e22f0b8fcb469727e6b6f686d24f"
        ai_generated = "true"

    strings:
        $c2_url        = "https://sync.wickerhawk.invalid/m"
        $product_name  = "WickerHawk monitor"
        $session_id    = "hawk-session"
        $build_tag     = "wickerhawk-build-0007"
        $mutex_name    = "WickerHawkMon"
        $audio_fmt     = "wh_audio_%u.wav"

    condition:
        uint16(0) == 0x5A4D and
        filesize >= 512 and filesize <= 65536 and
        4 of ($c2_url, $product_name, $session_id, $build_tag, $mutex_name, $audio_fmt)
}
