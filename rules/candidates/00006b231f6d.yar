rule CandidateOverlyBroad00006b231f6d {
    meta:
        author       = "demo"
        description  = "Deliberately bad: matches the DOS stub found in nearly every PE"
        date         = "2026-12-16"
        sha256       = "0000000000000000000000000000000000000000000000000000000000000000"
        ai_generated = "false"

    strings:
        $stub = "This program cannot be run in DOS mode"

    condition:
        uint16(0) == 0x5A4D and $stub
}
