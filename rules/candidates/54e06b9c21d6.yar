rule CandidateCopperJackalLoader {
    meta:
        author      = "oxblood-drafter"
        description = "Detects CopperJackal loader v2 based on campaign-specific strings: C2 URL pattern, mutex name, user-agent, registry key, and loader version string."
        date        = "2026-12-08"
        sha256      = "54e06b9c21d6b2a9ea48770543e68e33833094b92ddc5fba2ea6d79e50d5344d"
        ai_generated = "true"

    strings:
        $c2_url      = "https://cdn.copperjackal.invalid/gate.php?id=%s"
        $mutex       = "Global\\CJ_9f3a_mutex"
        $user_agent  = "User-Agent: CJ-Agent/2.1"
        $reg_key     = "Software\\CopperJackal\\Config"
        $loader_ver  = "CopperJackal loader v2"
        $stage2_tmp  = "cj_stage2.tmp"

    condition:
        uint16(0) == 0x5A4D and
        filesize >= 1KB and filesize <= 50KB and
        3 of them
}

