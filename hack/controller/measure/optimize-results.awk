BEGIN {
    FS = OFS = "\t"
    print "device", "version", "id", "value", "unit", "status", "reason"
}

FILENAME == ARGV[1] {
    if ($1 == "identity") {
        identity = $3
    } else if ($1 == "console") {
        print "physical console " $2 " " $3 > "/dev/stderr"
    } else if ($1 == "process_start") {
        start = $2
    } else if ($1 == "process_end") {
        end = $2
    } else if ($1 == "resident") {
        if ($2 == 0) cpu_start = $3
        if ($2 == 60) cpu_end = $3
        if ($4 > peak) peak = $4
        if ($2 == sample_count) sample_count++
    } else if ($1 == "stage") {
        key = $2 SUBSEP $3
        if (key in event) repeated[$2] = 1
        event[key] = $4 + 0
    } else if ($1 == "http") {
        id = $2
        samples[id]++
        response[id SUBSEP $4 SUBSEP $3] = 1
        if ($3 == 0) {
            key = id SUBSEP $4
            valid[key]++
            if ($5 > elapsed[key]) elapsed[key] = $5
            if ($6 > first_byte[key]) first_byte[key] = $6
            if ($7 > connect[key]) connect[key] = $7
            if ($8 > speed[key]) speed[key] = $8
            if (!(key in slowest) || $8 < slowest[key]) slowest[key] = $8
        }
    }
    next
}

FNR == 1 { next }

function elapsed_stages(id, stages,   count, part, i, key, first, last, finish) {
    if (id in repeated) return -1
    count = split(stages, part, ",")
    for (i = 1; i <= count; i++) {
        key = id SUBSEP part[i]
        if (!(key in event) || (i > 1 && event[key] < last)) return -1
        last = event[key]
        if (i == 1) first = last
        if (i == count - 1) finish = last
    }
    return finish - first
}

function http_failure(id, expected,   key, part, cause) {
    for (key in response) {
        split(key, part, SUBSEP)
        if (part[1] == id && (part[2] != expected || part[3] != 0)) {
            cause = cause ",HTTP:" part[2] "/curl:" part[3]
        }
    }
    return cause
}

{
    id = $1
    mode = $2
    metric = $4
    key = id SUBSEP $5
    unit = metric
    value = "-"
    verdict = "blocked"
    reason = "fixture_required:" $3
    observed_version = identity == sha ? version : "unverified"

    if (transport != 0) {
        reason = "transport_exit:" transport
    } else if (mode == "resident") {
        reason = "resident_samples_incomplete"
        if (identity != sha) {
            reason = "controller_release_unverified"
        } else if (sample_count == 61 && start != "" && start == end && cpu_end >= cpu_start) {
            value = metric == "cpu_pct" ? sprintf("%.6f", (cpu_end-cpu_start)*100/60) : peak
            verdict = "observed"
            reason = "partial_goal"
        }
    } else if (mode == "scenario" || mode == "stages") {
        elapsed_time = elapsed_stages(id, $3)
        if (identity == sha && elapsed_time >= 0) {
            value = elapsed_time
            verdict = "observed"
            reason = "baseline_required"
            if (mode == "stages") reason = "stages:" $3
        }
    } else {
        reason = "controller_release_unverified"
        if (identity == sha || $3 !~ /^local\//) {
            reason = "http_samples_missing"
            if (samples[id] == 0) {
                verdict = "blocked"
            } else if (samples[id] != 5 || valid[key] != 5) {
                verdict = "fail"
                reason = sprintf("http_valid:%d/5%s", valid[key], http_failure(id, $5))
            } else {
                if (metric == "total_ms") value = elapsed[key] * 1000
                if (metric == "ttfb_ms") value = first_byte[key] * 1000
                if (metric == "connect_ms") value = connect[key] * 1000
                if (metric == "throughput_mbps") value = speed[key] * 8 / 1000000
                verdict = "observed"
                reason = "baseline_required"
                split($6, rule, ":")
                if (rule[1] == "max" || rule[1] == "partial") {
                    verdict = value > rule[2] ? "fail" : (rule[1] == "max" ? "pass" : "observed")
                    reason = rule[1] == "partial" && verdict == "observed" ? "partial_goal" : "max:" rule[2]
                } else if (rule[1] == "min") {
                    verdict = slowest[key] * 8 / 1000000 >= rule[2] ? "pass" : "fail"
                    reason = sprintf("min:%s,slowest_mbps:%.3f", rule[2], slowest[key] * 8 / 1000000)
                }
                value = sprintf("%.3f", value)
            }
        }
    }
    if (observed_version == "unverified" && verdict == "pass") {
        verdict = "observed"
        reason = "controller_release_unverified"
    }
    print device, observed_version, id, value, unit, verdict, reason
}
