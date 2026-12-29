router.start()
router.wait_for_unit("multi-user.target")
router.succeed("mountpoint /sys/fs/bpf")
for suite in ["ebpf", "netns"]:
    with subtest(suite):
        print(
            router.succeed(
                f"CIDRWALL_BIN=$(command -v cidrwall) cidrwall-test-{suite} --ignored --test-threads=12 2>&1"
            )
        )
