rule OxbloodEicarTestFile
{
    meta:
        author      = "Slavetomints"
        description = "EICAR antivirus test file. Harmless; used to prove the scan path end to end."
        reference   = "https://www.eicar.org/download-anti-malware-testfile/"
        date        = "2026-12-07"
        severity    = "info"

    strings:
        $marker = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"

    condition:
        filesize < 1KB and $marker
}
