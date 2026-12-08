rule CandidateVelvetHeronBeacon {
    meta:
        author      = "oxblood-drafter"
        description = "Detects VelvetHeron beacon implant based on campaign strings, named pipe, C2 URL, and data path"
        date        = "2026-12-08"
        sha256      = "2ed17d4ad415f9040f804616527d5ccc0e99232734f6ab0baac45e47848fa615"
        ai_generated = "true"

    strings:
        $c2_url      = "tcp://relay.velvetheron.invalid:8443"
        $beacon_id   = "VelvetHeron::Beacon"
        $pipe_name   = "\\\\.\\pipe\\heron-pipe-7c21"
        $campaign_fmt = "vh_campaign=%d&host=%s"
        $data_path   = "C:\\ProgramData\\vheron\\cache.dat"
        $build_tag   = "velvetheron-build-0000"

    condition:
        uint16(0) == 0x5A4D
        and filesize >= 2048
        and filesize <= 65536
        and 3 of them
}

