# Require one top-level auth include of system-auth and no later auth modules.
# The fingerprint rule is inserted before this include; on a match it is PAM
# sufficient and therefore skips everything after it in the auth stack.
$1 == "auth" && ($2 == "include" || $2 == "substack") && $3 == "system-auth" {
    includes++
    seen = 1
    next
}
$1 ~ /^-?auth$/ && seen {
    print "An auth rule appears after the system-auth include and would be skipped on fingerprint success: " $0 > "/dev/stderr"
    bad = 1
}
END {
    if (includes != 1) {
        print "Expected exactly one top-level auth include/substack of system-auth" > "/dev/stderr"
        bad = 1
    }
    if (bad) exit 1
}
