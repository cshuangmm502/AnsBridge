package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/ecdsa"
	bn254 "github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/math/emulated"
	"math/big"
	"time"
)

// Signature represents the signature for some message.
type Signature[Scalar emulated.FieldParams] struct {
	R, S emulated.Element[Scalar]
}

// PublicKey represents the public key to verify the signature for.
type PublicKey[Base, Scalar emulated.FieldParams] sw_emulated.AffinePoint[Base]

// Verify asserts that the signature sig verifies for the message msg and public
// key pk. The curve parameters params define the elliptic curve.
//
// We assume that the message msg is already hashed to the scalar field.
func (pk PublicKey[T, S]) VerifySignature(api frontend.API, params sw_emulated.CurveParams, msg *emulated.Element[S], sig *Signature[S]) {
	cr, err := sw_emulated.New[T, S](api, params)
	if err != nil {
		// TODO: softer handling.
		panic(err)
	}
	scalarApi, err := emulated.NewField[S](api)
	if err != nil {
		panic(err)
	}
	baseApi, err := emulated.NewField[T](api)
	if err != nil {
		panic(err)
	}
	pkpt := sw_emulated.AffinePoint[T](pk)
	sInv := scalarApi.Inverse(&sig.S)
	msInv := scalarApi.MulMod(msg, sInv)
	rsInv := scalarApi.MulMod(&sig.R, sInv)

	// q = [rsInv]pkpt + [msInv]g
	q := cr.JointScalarMulBase(&pkpt, rsInv, msInv)
	qx := baseApi.Reduce(&q.X)
	qxBits := baseApi.ToBits(qx)
	rbits := scalarApi.ToBits(&sig.R)
	if len(rbits) != len(qxBits) {
		panic("non-equal lengths")
	}
	for i := range rbits {
		api.Println(rbits[i], qxBits[i])
		api.AssertIsEqual(rbits[i], qxBits[i])
	}
}

// 电路里面的mimc哈希请调用"github.com/consensys/gnark/std/hash/mimc"包
func (pk PublicKey[T, S]) VerifyPkHash(api frontend.API, pkHash frontend.Variable) {
	mimc_hash, _ := mimc.NewMiMC(api)
	for _, limb := range pk.X.Limbs {
		mimc_hash.Write(limb)
	}
	for _, limb := range pk.Y.Limbs {
		mimc_hash.Write(limb)
	}
	computed_hash := mimc_hash.Sum()
	//api.Println("Computed in circuit:", computed_hash)
	api.AssertIsEqual(computed_hash, pkHash)
}

func VerifyAggPkHash(api frontend.API, pkHash frontend.Variable, epk, spk PublicKey[emulated.FieldParams, emulated.FieldParams]) {
	mimc_hash, _ := mimc.NewMiMC(api)
	for _, limb := range spk.X.Limbs {
		mimc_hash.Write(limb)
	}
	for _, limb := range spk.Y.Limbs {
		mimc_hash.Write(limb)
	}
	for _, limb := range epk.X.Limbs {
		mimc_hash.Write(limb)
	}
	for _, limb := range epk.Y.Limbs {
		mimc_hash.Write(limb)
	}
	computed_agg_pk_hash := mimc_hash.Sum()
	api.Println("Computed in circuit:", computed_agg_pk_hash)

}

type EcdsaCircuit[T, S emulated.FieldParams] struct {
	Sig     Signature[S]
	Msg     emulated.Element[S]
	SPub    PublicKey[T, S]
	EPub    PublicKey[T, S]
	Pk_Hash frontend.Variable `gnark:",public"`
}

func (c *EcdsaCircuit[T, S]) Define(api frontend.API) error {
	// Prove that we know a public key `pk` whose hash equals `Hash`

	c.EPub.VerifyPkHash(api, c.Pk_Hash)
	c.EPub.VerifySignature(api, sw_emulated.GetCurveParams[T](), &c.Msg, &c.Sig)
	return nil
}

// 电路外的mimc哈希请调用"github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
func main() {
	privKey, err := ecdsa.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pubKey := privKey.PublicKey

	//sign
	msg := []byte("Hello World123")
	sigBin, _ := privKey.Sign(msg, nil)

	//check that the signature is correct
	flag, _ := pubKey.Verify(sigBin, msg, nil)
	if !flag {
		panic("invalid signature")
	}
	fmt.Println("Signature verified")

	// unmarshal signature
	var sig ecdsa.Signature
	sig.SetBytes(sigBin)
	r, s := new(big.Int), new(big.Int)
	r.SetBytes(sig.R[:32])
	s.SetBytes(sig.S[:32])
	msgHash := ecdsa.HashToInt(msg)

	//todo电路内外全部改为计算32位数据
	f := bn254.NewMiMC()
	for i := 0; i < len(pubKey.A.X.Bits()); i++ {
		buf := make([]byte, 8)
		binary.BigEndian.PutUint64(buf, pubKey.A.X.Bits()[i])
		_, err := f.Write(buf)
		if err != nil {
			fmt.Println("data write error:", err)
			panic(err)
		}
	}
	for i := 0; i < len(pubKey.A.Y.Bits()); i++ {
		buf := make([]byte, 8)
		binary.BigEndian.PutUint64(buf, pubKey.A.Y.Bits()[i])
		_, err := f.Write(buf)
		if err != nil {
			fmt.Println("data write error:", err)
			panic(err)
		}
	}

	hash := f.Sum(nil)
	if len(hash) < 32 {
		padding := make([]byte, 32-len(hash))
		hash = append(hash, padding...)
	}
	hashInt := big.NewInt(0).SetBytes(hash)

	start := time.Now()
	circuit := EcdsaCircuit[emulated.BN254Fp, emulated.BN254Fr]{}

	ccs, _ := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &circuit)
	fmt.Printf("Circuit Compiling spends %s:", time.Since(start))

	var buf bytes.Buffer
	_, err = ccs.WriteTo(&buf)
	if err != nil {
		panic(err)
	}

	circuitSizeBytes := buf.Len()
	circuitSizeKB := float64(circuitSizeBytes) / 1024.0

	fmt.Printf("Circuit size: %.2f KB\n", circuitSizeKB)

	start = time.Now()
	// groth16 zkSNARK: Setup
	pk, vk, _ := groth16.Setup(ccs)

	var vkbuf bytes.Buffer
	_, err = vk.WriteTo(&vkbuf)
	if err != nil {
		panic(err)
	}

	vkSizeBytes := vkbuf.Len()
	vkSizeKB := float64(vkSizeBytes) / 1024.0
	fmt.Printf("vk size: %.2f KB\n", vkSizeKB)

	assignment := EcdsaCircuit[emulated.BN254Fp, emulated.BN254Fr]{
		Sig: Signature[emulated.BN254Fr]{
			R: emulated.ValueOf[emulated.BN254Fr](r),
			S: emulated.ValueOf[emulated.BN254Fr](s),
		},
		Msg: emulated.ValueOf[emulated.BN254Fr](msgHash),
		SPub: PublicKey[emulated.BN254Fp, emulated.BN254Fr]{
			X: emulated.ValueOf[emulated.BN254Fp](privKey.PublicKey.A.X),
			Y: emulated.ValueOf[emulated.BN254Fp](privKey.PublicKey.A.Y),
		},
		EPub: PublicKey[emulated.BN254Fp, emulated.BN254Fr]{
			X: emulated.ValueOf[emulated.BN254Fp](privKey.PublicKey.A.X),
			Y: emulated.ValueOf[emulated.BN254Fp](privKey.PublicKey.A.Y),
		},
		Pk_Hash: hashInt.String(),
	}
	fmt.Printf("keyGen spends %s:", time.Since(start))

	start = time.Now()
	witness, _ := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
	publicWitness, _ := witness.Public()
	proof, _ := groth16.Prove(ccs, pk, witness)
	fmt.Printf("proof generetion spends %s:", time.Since(start))
	var buf_proof bytes.Buffer
	_, err = proof.WriteTo(&buf_proof)
	if err != nil {
		panic(err)
	}

	proofSizeBytes := buf_proof.Len()
	proofSizeKB := float64(proofSizeBytes) / 1024.0

	fmt.Printf("proof size: %.2f KB\n", proofSizeKB)

	start = time.Now()
	err = groth16.Verify(proof, vk, publicWitness)
	if err != nil {
		fmt.Println("verification failed:", err)
		return
	}
	fmt.Println("verification succeeded")
	fmt.Printf("Witness verification spends %s:", time.Since(start))
}
