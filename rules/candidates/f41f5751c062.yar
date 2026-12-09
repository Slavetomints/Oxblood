rule CandidateIronWrenDropper {
    meta:
        author      = "oxblood-drafter"
        description = "Detects IronWren dropper family based on campaign-specific strings, mutex name, C2 URL, and task scheduler command."
        date        = "2026-12-09"
        sha256      = "f41f5751c062dcf7d8db8e168fdb26745148300dda3844d445faf778cd0d6e24"
        ai_generated = "true"

    strings:
        $c2_url       = "https://api.ironwren.invalid/checkin"
        $mutex        = "Local\\IronWrenInstance"
        $payload_path = "%TEMP%\\iwren_payload.bin"
        $product      = "IronWren dropper 1.4"
        $task_cmd     = "schtasks /create /tn WrenUpdate"
        $task_fmt     = "wren_task_%08x"

    condition:
        uint16(0) == 0x5A4D and
        filesize < 20KB and
        4 of them
}
