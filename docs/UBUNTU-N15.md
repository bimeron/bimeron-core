# Ubuntu systemd acceptance without CAP_SYS_BOOT (N-15)

Run on a dedicated supported Ubuntu host with systemd as PID 1, an independent console and the [Linux prerequisites](LINUX.MD). Runtime acceptance is pending. Use the installed service, a disposable KillSwitch-enabled packet VPN profile and a controlled server. Reserve a wildcard DNS name with a known answer, an HTTPS endpoint reporting the source address, and a directly reachable HTTP probe by IP outside all kill-switch exceptions. Verify the probes before starting. Keep profile contents, credentials and raw network captures out of published evidence.

## Setup and baseline

Use a root Bash console for system commands and the configured control owner's shell for client commands. Start with the VPN disconnected, the unit either active or inactive, no recovery journal and no competing network changes. Record the original active and enabled states. Inspect the complete unit including drop-ins. Use the stock executable and daemon command below; resolve any local overrides or extra lifecycle hooks before testing.

```bash
u=bimeron-core.service
bin=/usr/local/lib/bimeron/bimeron-core
d=/run/systemd/system/$u.d
systemctl cat "$u"
systemctl show "$u" -p ActiveState -p UnitFileState -p ExecStart -p Restart -p CapabilityBoundingSet
sha256sum "$bin"
cat /etc/os-release
uname -r
systemctl --version
nft --version
```

At baseline, connected, after each stop, after the crash, after recovery and after rollback, save timestamped output of `ip -br addr`, `ip -4 route show table all`, `ip -6 route show table all`, `ip -4 rule`, `ip -6 rule`, `nft -s list ruleset`, `ls -l /etc/resolv.conf`, `cat /etc/resolv.conf` and (for resolved) `resolvectl status`. Record journal existence with `test -e /run/bimeron/state.json`. Keep evidence private and outside /run. Compare rules and addresses semantically, allowing lifetime/counter changes.

Reserve three previously absent drop-in names below (including in /etc and vendor unit directories). Abort on a collision. Record whether the /run directory already existed. Create only these test files. Disable automatic restart in both passes so the crash can be observed.

```bash
mkdir -p "$d"
printf '[Service]\nRestart=no\n' > "$d/zz-n15-restart.conf"
systemctl daemon-reload
systemctl restart "$u"
systemctl show "$u" -p Restart -p MainPID
```

Require Restart=no. For each daemon start record its fresh MainPID and masks before sending client commands. Verify the PID still matches afterward.

```bash
pid=$(systemctl show "$u" -p MainPID --value)
grep -E '^Cap(Inh|Prm|Eff|Bnd|Amb):' "/proc/$pid/status"
```

## Two passes

Run steps 1–5 with baseline rights. Then, with the daemon stopped and the host clean, add the restriction below, reload, start and repeat with the same binary, profile and fixtures. The inverted assignment intersects the existing bounding set. Verify the observed masks: each restricted mask must equal the matching baseline mask with bit 22 cleared (hex 00400000). If already absent from the baseline bounding set, record that the host cannot demonstrate the effect of removing it. [systemd.exec(5)](https://man7.org/linux/man-pages/man5/systemd.exec.5.html#CAPABILITIES)

```bash
printf '[Service]\nCapabilityBoundingSet=~CAP_SYS_BOOT\n' > "$d/zz-n15-cap.conf"
systemctl daemon-reload
systemctl start "$u"
```

1. In the control owner's shell set `bin=/usr/local/lib/bimeron/bimeron-core` and `profile` to the absolute test profile path. Run `"$bin" start "$profile"` and poll `"$bin" status` for at most 120 seconds until connected. Query the HTTPS fixture with `curl --noproxy '*' --max-time 10 "$egress_url"` and compare its response with the expected VPN exit. Resolve a fresh fixture name with `getent ahostsv4 "$fresh_name"`. Require the known answer. Verify the TUN DNS and routing domain ~. with resolved, or nameserver 198.18.0.2 in file mode. Observe UDP/TCP port 53 on the physical interface during the query and verify the fresh name was not sent there. Record the connected nft rules.
2. Run `"$bin" stop`. Require a responsive disconnected daemon, restored ordinary connectivity and DNS, and a clean network snapshot with no VPN journal, tunnel, routes or owned nft tables. Reconnect, then run `systemctl stop "$u"` from the console. Require inactive and the same cleanup.
3. Start the service, check its masks and reconnect. Verify Restart=no, capture the connected snapshot, then use `systemctl kill --kill-whom=main --signal=SIGKILL "$u"` from the console (older systemctl versions spell the selector `--kill-who=main`; check local help). Require MainPID=0 through at least the original restart delay, a retained journal and retained kill-switch rules. Repeat the previously successful direct probe with `curl --noproxy '*' --interface "$physical_if" --max-time 5 "$direct_http_url"`; require failure and verify the fixture is healthy independently. Stop on any unexpected access.
4. Run the recover CLI under the same service restrictions using the following temporary replacement for ExecStart. The shell records its own masks immediately before exec. Verify the installed binary is ordinary (no set-ID bits or file capabilities), NoNewPrivileges=yes, and compare the logged masks with this pass's daemon masks. Require a new successful invocation, a zero exit and the clean network snapshot including direct probe and DNS. Preserve logs before changing the override.

   ```bash
   cat > "$d/zz-n15-recover.conf" <<'EOF'
   [Service]
   Type=oneshot
   ExecStart=
   ExecStart=/bin/sh -c 'grep "^Cap" /proc/$$$$/status && exec /usr/local/lib/bimeron/bimeron-core recover'
   EOF
   systemctl daemon-reload
   systemctl start "$u"
   systemctl show "$u" -p Result -p ExecMainStatus -p InvocationID
   journalctl -u "$u" --since '5 minutes ago' --no-pager
   ```

5. Remove only the recover drop-in, reload, start the daemon, verify its masks and repeat connect and CLI stop. Stop the unit before the next pass or rollback.

## Rollback and result

On success or interruption, use the console. Stop a live daemon gracefully. If a journal remains, retain evidence and use the documented [Linux recovery procedure](LINUX.MD#dns-and-recovery); record any fallback to original rights as a failed restricted run. Resolve a DNS conflict with the host owner before selecting a recovery policy. Never flush the host firewall or overwrite unrelated rules. Remove only the N-15 drop-ins created by this run, remove the runtime directory with rmdir only if created here and empty, then run `systemctl daemon-reload`. Reset a test-induced failed state with `systemctl reset-failed "$u"` if necessary. Restore the initial active/inactive state and verify unit contents, restart policy, enablement, DNS, routes, nft rules, journal absence and connectivity against baseline.

For each pass report the binary hash, versions, DNS backend, PID/masks per invocation, probe results, exit statuses, snapshot references and rollback outcome. A missing observation, unexpected mask or network difference leaves N-15 open. A documentation review alone does not validate the installed service.
