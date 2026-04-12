package banner

import (
	"fmt"
)

// prints the version message
const version = "v0.0.2"

func PrintVersion() {
	fmt.Printf("Current goswagger version %s\n", version)
}

// Prints the Colorful banner
func PrintBanner() {
	banner := `                                                                 
   ____ _ ____   _____ _      __ ____ _ ____ _ ____ _ ___   _____
  / __  // __ \ / ___/| | /| / // __  // __  // __  // _ \ / ___/
 / /_/ // /_/ /(__  ) | |/ |/ // /_/ // /_/ // /_/ //  __// /    
 \__, / \____//____/  |__/|__/ \__,_/ \__, / \__, / \___//_/     
/____/                               /____/ /____/
`
	fmt.Printf("%s\n%60s\n\n", banner, "Current goswagger version "+version)
}

