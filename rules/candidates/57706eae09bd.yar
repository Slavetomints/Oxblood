rule CandidateJadeCobraLocker {
    meta:
        author      = "oxblood-drafter"
        description = "Detects JadeCobra ransomware locker based on campaign-specific strings, mutex name, C2 URL pattern, ransom note filename, and encrypted file extension."
        date        = "2026-12-18"
        sha256      = "57706eae09bddfba1398ed2901d2cadcc8fae590092f8171b3f3bf3107706a83"
        ai_generated = "true"

    strings:
        $url        = "https://pay.jadecobra.invalid/%s"
        $mutex      = "JadeCobraMutex"
        $locker     = "JadeCobra locker"
        $note       = "README_JADE.txt"
        $vss        = "vssadmin delete shadows /all /quiet"
        $ext        = ".jadecobra"

    condition:
        uint16(0) == 0x5A4D and
        filesize >= 1KB and filesize <= 10MB and
        3 of ($url, $mutex, $locker, $note, $vss, $ext)
}
