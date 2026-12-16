rule CandidateCopperJackalLoader {
    meta:
        author      = "oxblood-drafter"
        description = "Detects CopperJackal loader family based on campaign-specific strings, mutex, C2 URL pattern, and User-Agent"
        date        = "2026-12-16"
        sha256      = "587fc35001e52b76db5c8d27a133b255a99f0711c3a47bd76d5b8a26600a7990"
        ai_generated = "true"

    strings:
        $c2_url     = "https://cdn.copperjackal.invalid/gate.php?id=%s"
        $mutex      = "Global\\CJ_9f3a_mutex"
        $useragent  = "User-Agent: CJ-Agent/2.1"
        $regkey     = "Software\\CopperJackal\\Config"
        $loader_str = "CopperJackal loader v2"
        $tmpfile    = "cj_stage2.tmp"

    condition:
        uint16(0) == 0x5A4D and
        filesize >= 1KB and filesize <= 20KB and
        3 of ($c2_url, $mutex, $useragent, $regkey, $loader_str, $tmpfile)
}
