package main

import (
	"crypto/ed25519"
	"fmt"
	"log"
	"time"
)

const (
	BLOCK6210776 = "b6e1a46d3a20a98077c775c0256ec267d3e404fc82810b88dad300567dd8e16c"
	BLOCK6210770 = "b5cfc7e4aa55354ffa2ae5f0f8673e80ec2dc6ac2b4920be25839d5fd099319b"
	BLOCK6210775 = "274878b1565a77fe8559521513c122e8ef85e1832726ed03646ecd1dc809f3a2"
)

type Candidate struct {
	Pk   ed25519.PublicKey
	Sk   ed25519.PrivateKey
	Rand []byte
	Name string
	Pi   []byte
}

func TriggerElection() time.Time {
	log.Printf("T1 is generated")
	start := time.Now()
	return start
}

func main() {
	pk, sk, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	fmt.Println(pk)
	fmt.Println(sk)
	r, pi := Evaluate(sk, pk, []byte(BLOCK6210770))
	fmt.Println(r)
	fmt.Println(pi)
}
