rule CandidateAshenMothStealer {
    meta:
        author      = "oxblood-drafter"
        description = "Detects AshenMoth stealer family based on campaign strings, C2 URL, exfil filename pattern, and window class name"
        date        = "2026-12-08"
        sha256      = "fba54d731fe7e4b0f31659cb025ee3f91544e6024bdfd93d5835018dfcdad588"
        ai_generated = "true"

    strings:
        $url         = "https://drop.ashenmoth.invalid/upload"
        $exfil_fmt   = "moth_exfil_%s.zip"
        $build_tag   = "AshenMoth stealer build"
        $wnd_class   = "AshenMothWndClass"
        $build_id    = "ashenmoth-build-0003"
        $del_cmd     = "cmd /c del /q %s"

    condition:
        uint16(0) == 0x5A4D and
        filesize >= 1KB and filesize <= 50KB and
        4 of ($url, $exfil_fmt, $build_tag, $wnd_class, $build_id, $del_cmd)
}
