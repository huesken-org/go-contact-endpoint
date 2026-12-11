package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
	"github.com/RudolfVonKrugstein/go-contact-endpoint/sendmail"
	"github.com/RudolfVonKrugstein/go-contact-endpoint/server"
)

type args struct {
	Config string
}

func main() {
	// cli arguments
	configPath := flag.String("config", "config.yaml", "Config file location")
	flag.Parse()

	// config loading
	config, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// a second signal stops the service immediately
	context.AfterFunc(ctx, stop)

	if err := server.Run(ctx, config, &sendmail.RealMailSender{}); err != nil {
		log.Fatal(err)
	}
}
