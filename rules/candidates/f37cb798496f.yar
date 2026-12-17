rule CandidateDuskViperRAT {
    meta:
        author      = "oxblood-drafter"
        description = "Detects DuskViper RAT based on campaign-specific strings, mutex, C2 URL, and registry key"
        date        = "2026-12-17"
        sha256      = "f37cb798496fe0c77f10e8bbd2ae2eeb572b0feb34113c67b0fb663ef229d3ef"
        ai_generated = "true"

    strings:
        $c2_url      = "https://c2.duskviper.invalid/poll"
        $mutex       = "Global\\DV_7731_lock"
        $reg_key     = "Software\\DuskViper\\Run"
        $rat_banner  = "DuskViper RAT 3.2"
        $cmd_fmt     = "dv_cmd_%04x"
        $shell_prompt = "dv-shell>"

    condition:
        uint16(0) == 0x5A4D and
        filesize < 64KB and
        4 of ($c2_url, $mutex, $reg_key, $rat_banner, $cmd_fmt, $shell_prompt)
}
