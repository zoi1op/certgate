// Хук OpenVPN для локального каталога.
package main

import (
	"log"
	"os"

	"github.com/zoi1op/certgate/providers/openvpn"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: certgate-openvpn /absolute/state/directory")
	}
	// При подключении OpenVPN добавляет путь к временному конфигу.
	if err := openvpn.RunHook(os.Args[1], os.Getenv); err != nil {
		log.Fatal(err)
	}
}
