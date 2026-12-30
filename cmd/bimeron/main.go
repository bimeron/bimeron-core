package main

import (
	"bimeron/internal/accesskey"
	"bimeron/internal/routing"
	"bimeron/internal/safefile"
	"bimeron/internal/xrayengine"
	"bimeron/internal/xrayjson"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime"
)

var errServiceStartPermission = errors.New("service owner needs start permission; restore the service")

func main() {
	if len(os.Args) > 1 && os.Args[1] == xrayjson.ChildCommand {
		if !xrayjson.NativePrototype() || xrayengine.Run(os.Args[2:]) != nil {
			os.Exit(1)
		}
		return
	}
	if err := run(os.Args[1:]); err != nil {
		// A subcommand flag set has already printed its usage for -h.
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		if errors.Is(err, errServiceStartPermission) {
			os.Exit(78)
		}
		os.Exit(1)
	}
}

func printUsage(w io.Writer) {
	recoverUsage := "bimeron recover"
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		recoverUsage += " [--keep-current-dns]"
	}
	fmt.Fprintln(w, "bimeron version [-daemon]")
	fmt.Fprintln(w, "bimeron document (versioned JSON on stdin/stdout)\nbimeron geodata groups <geoip|geosite> <absolute-file>\nbimeron validate --json <absolute-profile-path>")
	fmt.Fprintln(w, "bimeron doctor [-output report.json] (read-only diagnostics)")
	fmt.Fprintln(w, "bimeron ikev2 profile -name <name> -server <DNS-name> [-apply | -remove] (Windows; preview by default)")
	fmt.Fprintln(w, "bimeron service install [-automatic] | update -source <absolute-path> -version <version> -sha256 <executable-sha256> | describe | start | stop | status | uninstall (Windows/Linux; Linux install also accepts -owner uid)")
	fmt.Fprintln(w, "bimeron daemon\nbimeron start <config-file>\nbimeron status\nbimeron watch\nbimeron stats (session traffic counters)\nbimeron capabilities (platform feature report)\nbimeron reconnect (retry a waiting reconnect now)\nbimeron stop (disconnect session)\nbimeron shutdown (disconnect and exit daemon)")
	fmt.Fprintln(w, "bimeron run <config-file | wireguard-file>\nbimeron validate <config-file>\nbimeron inspect <key-file>\nbimeron route <policy-file> <destination-IP> [domain]\nbimeron proxy [-listen 127.0.0.1:1080] [-policy file.json] <key-file | wireguard-file>\nbimeron connect [-policy file.json] [-dns 1.1.1.1,1.0.0.1] <key-file>\n"+recoverUsage+"\nbimeron check [-dns 1.1.1.1,1.0.0.1] <key-file>")
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage(os.Stdout)
		return nil
	}
	switch args[0] {
	case "xray-admit":
		return xrayAdmit(args[1:], os.Stdin, os.Stdout)
	case "subscription":
		return subscriptionCommand(args[1:])
	case "help", "-h", "-help", "--help":
		if len(args) != 1 {
			return fmt.Errorf("usage: bimeron help")
		}
		printUsage(os.Stdout)
		return nil
	case "repair-session":
		return repairSessionCommand(args[1:])
	case "repair-session-v3":
		return brokerProbeCommand(args[1:])
	case "document":
		if len(args) != 1 {
			return writeBridge(os.Stdout, bridgeResponse{}, fmt.Errorf("invalid arguments"))
		}
		return documentBridge(os.Stdin, os.Stdout)
	case "wireguard":
		if len(args) != 1 {
			return writeWireGuard(os.Stdout, wireguardResponse{}, invalidWireGuardRequest("invalid arguments"))
		}
		return wireguardBridge(os.Stdin, os.Stdout)
	case "geodata":
		return geoDataBridge(args[1:], os.Stdout)
	case "ikev2":
		return ikev2Command(args[1:])
	case "version":
		return versionCommand(args[1:])
	case "doctor":
		return doctor(args[1:])
	case "service":
		return serviceCommand(args[1:])
	case "daemon":
		return daemon(args[1:])
	case "start", "status", "stop", "shutdown", "reconnect":
		return controlCommand(args[0], args[1:])
	case "watch":
		return watchControl(args[1:])
	case "stats":
		return statsControl(args[1:])
	case "capabilities":
		return capabilitiesControl(args[1:])
	case "run":
		return runConfig(args[1:])
	case "validate":
		return validateConfig(args[1:])
	case "errors":
		return errorCatalog(args[1:], os.Stdout)
	case "check":
		return killSwitchHint(check(args[1:]))
	case "connect":
		return connect(args[1:])
	case "recover":
		return recoverVPN(args[1:])
	case "proxy":
		return killSwitchHint(serve(args[1:]))
	case "inspect":
		if len(args) != 2 {
			return fmt.Errorf("usage: bimeron inspect <key-file>")
		}
		b, err := safefile.Read(args[1], 64<<10)
		if err != nil {
			return fmt.Errorf("could not read key file")
		}
		p, err := accesskey.NewResolver().Resolve(context.Background(), string(b))
		if err != nil {
			return err
		}
		// Never include the password, username, prefix, name or config URL in diagnostics.
		kind := p.Type
		if kind == "" {
			kind = "shadowsocks"
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"type": kind, "tcp": map[string]any{"host": p.TCP.Host, "port": p.TCP.Port, "cipher": p.TCP.Cipher}, "udp": map[string]any{"host": p.UDP.Host, "port": p.UDP.Port, "cipher": p.UDP.Cipher}})
	case "route":
		if len(args) < 3 || len(args) > 4 {
			return fmt.Errorf("usage: bimeron route <policy-file> <destination-IP> [domain]")
		}
		var c routing.Config
		if err := readPolicy(args[1], "policy", &c); err != nil {
			return err
		}
		p, err := routing.Compile(c)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(args[2])
		if err != nil {
			return fmt.Errorf("invalid destination IP")
		}
		domain := ""
		if len(args) == 4 {
			domain = args[3]
		}
		fmt.Println(p.Decide(ip, domain))
		return nil
	default:
		return fmt.Errorf("unknown command")
	}
}
