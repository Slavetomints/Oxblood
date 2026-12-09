rule CandidateSaltMantisKeylogger {
    meta:
        author      = "oxblood-drafter"
        description = "Detects SaltMantis keylogger family based on distinctive strings, C2 URL, campaign tag, and hidden-window class name."
        date        = "2026-12-09"
        sha256      = "4b12e432c2c29e2b8d5a017358168e90a2fe00aaa9f7f0250c8e6460bddff926"
        ai_generated = "true"

    strings:
        $ftp_c2        = "ftp://store.saltmantis.invalid/in"
        $log_fmt       = "mantis_keys_%s.log"
        $session_fmt   = "sm_session=%s;slot=%d"
        $product_name  = "SaltMantis keylog module"
        $hook_marker   = "[SM-HOOK] installed"
        $build_tag     = "saltmantis-build-0007"
        $hidden_wnd    = "SaltMantisHiddenWindow"

    condition:
        uint16(0) == 0x5A4D and
        filesize >= 1KB and filesize <= 64KB and
        4 of ($ftp_c2, $log_fmt, $session_fmt, $product_name, $hook_marker, $build_tag, $hidden_wnd)
}
