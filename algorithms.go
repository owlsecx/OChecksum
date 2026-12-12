package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"hash/adler32"
	"hash/crc32"
	"hash/crc64"
	"hash/fnv"
	"strings"
)

type algo struct {
	name    string
	tag     string // BSD tag (SHA256 (file) = …)
	aliases []string
	new     func() hash.Hash
	hexLen  int
	crypto  bool
}

var algos = []*algo{
	{"md5", "MD5", nil, md5.New, 32, true},
	{"sha1", "SHA1", []string{"sha-1"}, sha1.New, 40, true},
	{"sha224", "SHA224", []string{"sha-224"}, sha256.New224, 56, true},
	{"sha256", "SHA256", []string{"sha-256", "sha2"}, sha256.New, 64, true},
	{"sha384", "SHA384", []string{"sha-384"}, sha512.New384, 96, true},
	{"sha512", "SHA512", []string{"sha-512"}, sha512.New, 128, true},
	{"sha512-224", "SHA512-224", []string{"sha512/224"}, sha512.New512_224, 56, true},
	{"sha512-256", "SHA512-256", []string{"sha512/256"}, sha512.New512_256, 64, true},
	{"sha3-224", "SHA3-224", nil, func() hash.Hash { return sha3.New224() }, 56, true},
	{"sha3-256", "SHA3-256", []string{"sha3"}, func() hash.Hash { return sha3.New256() }, 64, true},
	{"sha3-384", "SHA3-384", nil, func() hash.Hash { return sha3.New384() }, 96, true},
	{"sha3-512", "SHA3-512", nil, func() hash.Hash { return sha3.New512() }, 128, true},
	{"crc32", "CRC32", []string{"crc", "sfv"}, func() hash.Hash { return crc32.NewIEEE() }, 8, false},
	{"crc32c", "CRC32C", []string{"castagnoli"}, func() hash.Hash { return crc32.New(crc32.MakeTable(crc32.Castagnoli)) }, 8, false},
	{"crc64-iso", "CRC64-ISO", []string{"crc64"}, func() hash.Hash { return crc64.New(crc64.MakeTable(crc64.ISO)) }, 16, false},
	{"crc64-ecma", "CRC64-ECMA", nil, func() hash.Hash { return crc64.New(crc64.MakeTable(crc64.ECMA)) }, 16, false},
	{"adler32", "ADLER32", nil, func() hash.Hash { return adler32.New() }, 8, false},
	{"fnv32a", "FNV32A", []string{"fnv32"}, func() hash.Hash { return fnv.New32a() }, 8, false},
	{"fnv64a", "FNV64A", []string{"fnv64"}, func() hash.Hash { return fnv.New64a() }, 16, false},
	{"fnv128a", "FNV128A", []string{"fnv128"}, func() hash.Hash { return fnv.New128a() }, 32, false},
}

func findAlgo(name string) *algo {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, a := range algos {
		if a.name == n || strings.ToLower(a.tag) == n {
			return a
		}
		for _, al := range a.aliases {
			if al == n {
				return a
			}
		}
	}
	return nil
}

func mainAlgos() []*algo {
	var out []*algo
	for _, n := range []string{"md5", "sha1", "sha256", "sha512", "sha3-256", "crc32"} {
		out = append(out, findAlgo(n))
	}
	return out
}

func fmtHex(sum []byte, a *algo) string {
	s := hex.EncodeToString(sum)
	if CFG.Upper {
		return strings.ToUpper(s)
	}
	return s
}
