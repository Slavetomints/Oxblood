rule CandidateVelvetHeronBeacon {
    meta:
        author      = "oxblood-drafter"
        description = "Detects VelvetHeron beacon implant based on campaign strings, named pipe, C2 URL, and data path"
        date        = "2026-12-08"
        sha256      = "1511dd20a266da4baa18ba9971867447e63f53a3e331cae04ee0d88ebcabc1a1"
        ai_generated = "true"

    strings:
        $c2_url      = "tcp://relay.velvetheron.invalid:8443"
        $beacon_id   = "VelvetHeron::Beacon"
        $pipe_name   = "\\\\.\\pipe\\heron-pipe-7c21"
        $data_path   = "C:\\ProgramData\\vheron\\cache.dat"
        $http_fmt    = "vh_campaign=%d&host=%s"
        $build_tag   = "velvetheron-build-0007"

    condition:
        uint16(0) == 0x5A4D and
        filesize >= 1KB and filesize <= 32KB and
        4 of them
}
