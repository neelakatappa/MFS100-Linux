# Validate the authentication providers in an Arch-style system-auth stack.
# We intentionally reject unknown providers because a successful "sufficient"
# fingerprint result skips the remainder of the included auth stack.
function module_index(    i) {
    if ($2 ~ /^\[/) {
        for (i = 2; i <= NF; i++) if ($i ~ /\]$/) return i + 1
    }
    return 3
}

$1 ~ /^-?auth$/ {
    mi = module_index()
    module = $mi
    control = $2

    if (module !~ /^pam_(faillock|systemd_home|unix|permit|env|deny)\.so$/) {
        print "Unsupported auth module in system-auth: " $0 > "/dev/stderr"
        bad = 1
    }

    # pam_permit always succeeds. In this managed stack it is safe only as
    # optional; sufficient/requisite/extended success controls could bypass
    # password fallback after a failed fingerprint attempt.
    if (module == "pam_permit.so" && control != "optional") {
        print "pam_permit.so must use the optional control in system-auth: " $0 > "/dev/stderr"
        bad = 1
    }
    if (module == "pam_env.so" && control != "required" && control != "optional") {
        print "pam_env.so must use required or optional control in system-auth: " $0 > "/dev/stderr"
        bad = 1
    }
    if (module == "pam_unix.so" && control == "optional") {
        print "pam_unix.so cannot be optional in system-auth: " $0 > "/dev/stderr"
        bad = 1
    }

    if (module == "pam_faillock.so") {
        for (i = mi + 1; i <= NF; i++) {
            if ($i == "preauth") {
                pre++
                if (control != "required" && control != "requisite") {
                    print "pam_faillock preauth must be required or requisite: " $0 > "/dev/stderr"
                    bad = 1
                }
            }
            if ($i == "authfail") {
                fail++
                if (control != "required" && control != "requisite" && $2 !~ /default=die/) {
                    print "pam_faillock authfail must be required, requisite or default=die: " $0 > "/dev/stderr"
                    bad = 1
                }
            }
            if ($i == "authsucc") {
                succ++
                if (control != "required" && control != "sufficient") {
                    print "pam_faillock authsucc must be required or sufficient: " $0 > "/dev/stderr"
                    bad = 1
                }
            }
            if ($i ~ /^(dir|conf)=/) custom++
        }
    }
}

END {
    if (pre < 1 || fail < 1 || succ < 1 || custom > 0 || bad) {
        if (pre < 1 || fail < 1 || succ < 1)
            print "system-auth must contain pam_faillock preauth, authfail and authsucc stages" > "/dev/stderr"
        if (custom > 0)
            print "Custom pam_faillock dir/conf arguments are not supported" > "/dev/stderr"
        exit 1
    }
}
