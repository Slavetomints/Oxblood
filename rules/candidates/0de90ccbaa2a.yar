rule CandidateAshenMothStealer {
    meta:
        author      = "oxblood-drafter"
        description = "Detects AshenMoth stealer family based on campaign strings, C2 URL, exfil filename pattern, and window class name"
        date        = "2026-12-08"
        sha256      = "0de90ccbaa2a277306786c05874883c1e458dbb93fb859542af5c98476304808"
        ai_generated = "true"

    strings:
        $url         = "https://drop.ashenmoth.invalid/upload" ascii
        $build_tag   = "AshenMoth stealer build" ascii
        $wnd_class   = "AshenMothWndClass" ascii
        $exfil_fmt   = "moth_exfil_%s.zip" ascii
        $build_id    = "ashenmoth-build-0000" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize >= 1KB and filesize <= 512KB and
        3 of ($url, $build_tag, $wnd_class, $exfil_fmt, $build_id)
}
