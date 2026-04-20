package main

import (
	"flag"
	"log"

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

	server.StartAndListenForever(config, &sendmail.RealMailSender{})
}
