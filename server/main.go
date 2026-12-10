package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const defaultListen = "127.0.0.1:8080"
const defaultDatabase = "postgres://demo:demo-local-only@127.0.0.1:55432/outbound_demo?sslmode=disable"

func main() {
	var err error
	if len(os.Args) < 2 {
		err = serve(nil)
	} else {
		switch os.Args[1] {
		case "serve":
			err = serve(os.Args[2:])
		case "replay":
			err = replay(os.Args[2:])
		case "backtest":
			err = backtest(os.Args[2:])
		case "inventory":
			err = assetWorker(os.Args[2:])
		case "verify-evidence":
			err = verifyEvidence(os.Args[2:])
		default:
			err = errors.New("可用命令：serve、replay、backtest、inventory、verify-evidence")
		}
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Fatal(err)
	}
}

func serve(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := flags.String("listen", defaultListen, "本机监听地址")
	rulesPath := flags.String("rules", "rules/field.yaml", "规则 YAML 路径")
	console := flags.String("console", "console/dist", "控制台构建目录")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("serve 收到了未知参数")
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return errors.New("Demo 网关只能监听回环 IP")
	}
	rules, err := loadRules(*rulesPath)
	if err != nil {
		return fmt.Errorf("读取规则文件: %w", err)
	}
	dsn := os.Getenv("DEMO_DATABASE_URL")
	if dsn == "" {
		dsn = defaultDatabase
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	store := Store{pool}
	if err := store.migrate(ctx); err != nil {
		return fmt.Errorf("初始化数据库失败: %w", err)
	}
	var operator string
	account, err := user.Current()
	if err != nil {
		log.Printf("query gateway OS account: %v", err)
	} else {
		operator = account.Username
	}
	server := http.Server{
		Addr: *listen, Handler: API{store: store, rules: rules, operator: operator}.routes(*console),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second,
	}
	log.Printf("Demo gateway http://%s (rules %s)", *listen, rules.Version)
	return server.ListenAndServe()
}
