package signing_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"math/rand/v2"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

const (
	ruleHash      = `Value rules, hash: "is sha256: and 64 lowercase hex digits of a SHA-256"`
	ruleHashOf    = `Encodings: "Hashes of objects are always over payload bytes"`
	ruleBase64    = `Encodings: "Base64 is the standard alphabet of RFC 4648 section 4, with padding and no line breaks. A decoder rejects any text that does not encode back to itself."`
	ruleEd25519   = `Value rules, Ed25519 key: "is the base64 of 32 bytes (44 characters) that are not a point of small order"`
	ruleSmall     = `Encodings: "An Ed25519 key is never a point of small order. ... A string that decodes to one of the eight, in any byte form, is not an Ed25519 key, and no signature passes under one."`
	ruleScope     = `A secret names its signed scope: "Take the object's canonical bytes ("Canonical bytes"). The scope is sha256: followed by the 64 lowercase hex digits of the SHA-256 of those bytes."`
	ruleScopeNull = `A secret names its signed scope: "Second example, a root-only secret: the entry for models-deploy-key in the same snapshot. Its group and gid are null, and the canonical bytes are these 131 bytes"`
)

func TestHash(t *testing.T) {
	// The SHA-256 of no bytes and of "abc", from FIPS 180-2.
	if got, want := signing.HashOf(nil).String(), "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"; got != want {
		t.Errorf("HashOf of no bytes = %s, want %s\nrule: %s", got, want, ruleHashOf)
	}
	if got, want := signing.HashOf([]byte("abc")).String(), "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"; got != want {
		t.Errorf(`HashOf("abc") = %s, want %s`+"\nrule: %s", got, want, ruleHashOf)
	}

	const good = "sha256:5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8"
	h, err := signing.ParseHash(good)
	if err != nil {
		t.Fatalf("ParseHash(%q) failed: %v\nrule: %s", good, err, ruleHash)
	}
	if h[0] != 0x5d || h[1] != 0x0c || h[31] != 0xd8 {
		t.Errorf("ParseHash(%q) = %x", good, h[:])
	}
	if got := h.String(); got != good {
		t.Errorf("ParseHash(%q).String() = %q", good, got)
	}

	bad := []struct{ name, in string }{
		{"empty", ""},
		{"prefix alone", "sha256:"},
		{"no prefix", good[len("sha256:"):]},
		{"capital prefix", "SHA256:" + good[7:]},
		{"another separator", "sha256-" + good[7:]},
		{"another algorithm", "sha512:" + good[7:]},
		{"capital hex digits", "sha256:" + strings.ToUpper(good[7:])},
		{"one capital hex digit", "sha256:5D" + good[9:]},
		{"63 digits", good[:len(good)-1]},
		{"65 digits", good + "0"},
		{"a letter that is not hex", "sha256:" + "g" + good[8:]},
		{"space before", " " + good[:len(good)-1]},
		{"newline after", good[:len(good)-1] + "\n"},
		{"cut short as the documents show it", "sha256:5d0c..."},
		{"128 digits", good + good[7:]},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			if h, err := signing.ParseHash(tt.in); err == nil {
				t.Errorf("ParseHash(%q) = %s, want an error\nrule: %s", tt.in, h, ruleHash)
			}
		})
	}
}

func TestBase64(t *testing.T) {
	good := []struct {
		in   string
		want []byte
	}{
		{"", []byte{}},
		{"QQ==", []byte("A")},
		{"QUI=", []byte("AB")},
		{"QUJD", []byte("ABC")},
		{"+/+/", []byte{0xfb, 0xff, 0xbf}},
		{"AAAA", []byte{0, 0, 0}},
	}
	for _, tt := range good {
		got, err := signing.DecodeBase64(tt.in)
		if err != nil || !bytes.Equal(got, tt.want) {
			t.Errorf("DecodeBase64(%q) = %x, %v, want %x\nrule: %s", tt.in, got, err, tt.want, ruleBase64)
		}
		if back := signing.EncodeBase64(tt.want); back != tt.in {
			t.Errorf("EncodeBase64(%x) = %q, want %q\nrule: %s", tt.want, back, tt.in, ruleBase64)
		}
	}

	bad := []struct{ name, in string }{
		{"no padding", "QQ"},
		{"half the padding", "QQ="},
		{"too much padding", "QUI=="},
		{"padding alone", "===="},
		{"one character", "Q"},
		// "QR==" decodes to "A" in a decoder that ignores the four spare
		// bits of the R, and then one byte has two spellings.
		{"spare bits that are not zero, two characters", "QR=="},
		{"spare bits that are not zero, three characters", "QUJ="},
		{"newline at the end", "QUJD\n"},
		{"newline in the middle", "QU\nJD"},
		{"carriage return and newline", "QUJD\r\n"},
		{"line breaks every 76 characters, as MIME has them", strings.Repeat("QUJD", 19) + "\r\n" + "QUJD"},
		{"space", "QUJD "},
		{"space in the middle", "QU JD"},
		{"URL alphabet", "-_-_"},
		{"data after the padding", "QQ==QQ=="},
		{"padding in the middle", "QQ==QUJD"},
		{"a character from no alphabet", "QUJ*"},
		{"not ASCII", "QUJé"},
		{"zero byte", "QUJ\x00"},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := signing.DecodeBase64(tt.in); err == nil {
				t.Errorf("DecodeBase64(%q) = %x, want an error\nrule: %s", tt.in, got, ruleBase64)
			}
		})
	}

	// The rule itself, on every text of up to four characters over a small
	// alphabet that has the padding, a line break and both kinds of letter in
	// it: DecodeBase64 accepts exactly the texts that are the encoding of
	// something.
	alphabet := []byte("AQg/=\n")
	var try func(text []byte)
	try = func(text []byte) {
		got, err := signing.DecodeBase64(string(text))
		// Every encoding of n bytes is produced by encoding its own bytes,
		// so it is enough to ask a lenient decoder what those could be.
		lenient, lenientErr := base64.StdEncoding.DecodeString(string(text))
		isEncoding := lenientErr == nil && base64.StdEncoding.EncodeToString(lenient) == string(text)
		if (err == nil) != isEncoding {
			t.Errorf("DecodeBase64(%q) = %x, %v, and that the text is an encoding is %v\nrule: %s", text, got, err, isEncoding, ruleBase64)
		}
		if err == nil && signing.EncodeBase64(got) != string(text) {
			t.Errorf("DecodeBase64(%q) = %x, which encodes to %q\nrule: %s", text, got, signing.EncodeBase64(got), ruleBase64)
		}
		if len(text) < 4 {
			for _, c := range alphabet {
				try(append(text[:len(text):len(text)], c))
			}
		}
	}
	try(nil)
}

func TestParseEd25519Key(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	good := base64.StdEncoding.EncodeToString(key)
	if len(good) != 44 {
		t.Fatalf("the base64 of 32 bytes is %d characters", len(good))
	}
	got, err := signing.ParseEd25519Key(good)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("ParseEd25519Key(%q) = %x, %v\nrule: %s", good, got, err, ruleEd25519)
	}

	bad := []struct{ name, in string }{
		{"empty", ""},
		{"31 bytes, which is also 44 characters", base64.StdEncoding.EncodeToString(key[:31])},
		{"33 bytes, which is also 44 characters", base64.StdEncoding.EncodeToString(append(key[:32:32], 0))},
		{"30 bytes", base64.StdEncoding.EncodeToString(key[:30])},
		{"64 bytes", base64.StdEncoding.EncodeToString(append(key[:32:32], key...))},
		{"no padding", strings.TrimRight(good, "=")},
		{"URL alphabet", base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32))},
		{"newline after", good + "\n"},
		{"newline in place of the padding", good[:43] + "\n"},
		{"spare bits that are not zero", good[:42] + "p="},
		{"the host key form", "ed25519:" + good},
		{"hex", strings.Repeat("5a", 32)},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := signing.ParseEd25519Key(tt.in); err == nil {
				t.Errorf("ParseEd25519Key(%q) = %x, want an error\nrule: %s", tt.in, got, ruleEd25519)
			}
		})
	}
}

// smallOrderKeys returns the eight points of small order in the fourteen byte
// forms crypto/ed25519 reads as one of them: seven spellings of the y
// coordinate, each with either value of the bit that is the sign of x.
func smallOrderKeys(t *testing.T) [][]byte {
	t.Helper()
	var keys [][]byte
	for _, y := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000", // 0, order 4
		"0100000000000000000000000000000000000000000000000000000000000000", // 1, order 1, and order 2 with the sign bit
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p - 1, order 2
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p, which is 0 again
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p + 1, which is 1 again
	} {
		for _, sign := range []byte{0, 0x80} {
			key := unhex(t, y)
			key[31] |= sign
			keys = append(keys, key)
		}
	}
	return keys
}

// The curve of Ed25519 in plain arithmetic, as a second reading of the rule
// that shares nothing with the package: -x^2 + y^2 = 1 + d x^2 y^2 over the
// integers modulo p = 2^255 - 19.
var (
	edP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	edD = func() *big.Int {
		d := new(big.Int).ModInverse(big.NewInt(121666), edP)
		return d.Mul(d, big.NewInt(-121665)).Mod(d, edP)
	}()
)

type edPoint struct{ x, y *big.Int }

// edDecode reads 32 bytes as a point the way crypto/ed25519 does: it takes a
// y that is not reduced, and a zero x with its sign bit set. ok is false when
// the bytes are not a point of the curve.
func edDecode(key []byte) (pt edPoint, ok bool) {
	bigEndian := reversed(key)
	bigEndian[0] &= 0x7f
	y := new(big.Int).SetBytes(bigEndian)
	y.Mod(y, edP)

	// x^2 = (y^2 - 1) / (d y^2 + 1)
	yy := new(big.Int).Mul(y, y)
	u := new(big.Int).Sub(yy, big.NewInt(1))
	v := new(big.Int).Mul(edD, yy)
	v.Add(v, big.NewInt(1)).Mod(v, edP)
	xx := u.Mul(u, v.ModInverse(v, edP))
	xx.Mod(xx, edP)
	x := new(big.Int).ModSqrt(xx, edP)
	if x == nil {
		return edPoint{}, false
	}
	// Of the two roots, the even one, and the other one if the sign bit is
	// set.
	if x.Bit(0) == 1 {
		x.Sub(edP, x)
	}
	if key[31]&0x80 != 0 {
		x.Sub(edP, x).Mod(x, edP)
	}
	return edPoint{x, y}, true
}

// edAdd adds two points. The formula has no exceptions on this curve.
func edAdd(a, b edPoint) edPoint {
	mod := func(n *big.Int) *big.Int { return n.Mod(n, edP) }
	mul := func(m, n *big.Int) *big.Int { return mod(new(big.Int).Mul(m, n)) }
	x1y2, x2y1, y1y2, x1x2 := mul(a.x, b.y), mul(b.x, a.y), mul(a.y, b.y), mul(a.x, b.x)
	dxy := mul(edD, mul(x1x2, y1y2))
	one := big.NewInt(1)
	x := mul(new(big.Int).Add(x1y2, x2y1), new(big.Int).ModInverse(mod(new(big.Int).Add(one, dxy)), edP))
	y := mul(new(big.Int).Add(y1y2, x1x2), new(big.Int).ModInverse(mod(new(big.Int).Sub(one, dxy)), edP))
	return edPoint{x, y}
}

// edSmallOrder reports whether key is a point whose order divides 8: eight
// times the point is the neutral point (0, 1).
func edSmallOrder(key []byte) bool {
	pt, ok := edDecode(key)
	if !ok {
		return false
	}
	for range 3 {
		pt = edAdd(pt, pt)
	}
	return pt.x.Sign() == 0 && pt.y.Cmp(big.NewInt(1)) == 0
}

func TestParseEd25519KeySmallOrder(t *testing.T) {
	if testing.Short() {
		t.Skip("tries every small-order point; the job without -short runs it")
	}
	parse := func(key []byte) error {
		_, err := signing.ParseEd25519Key(base64.StdEncoding.EncodeToString(key))
		return err
	}

	// The fourteen byte forms are refused, and they are eight points.
	points := map[string]bool{}
	for _, key := range smallOrderKeys(t) {
		if err := parse(key); err == nil || !strings.Contains(err.Error(), "small order") {
			t.Errorf("ParseEd25519Key(%x) = %v, want an error that says small order\nrule: %s", key, err, ruleSmall)
		}
		pt, ok := edDecode(key)
		if !ok || !edSmallOrder(key) {
			t.Errorf("%x is not a point of small order by the arithmetic: the list in this test is wrong", key)
			continue
		}
		points[pt.x.String()+","+pt.y.String()] = true
	}
	if len(points) != 8 {
		t.Errorf("the fourteen byte forms are %d points, want 8", len(points))
	}

	// "In any byte form": ParseEd25519Key refuses exactly the keys that the
	// arithmetic says have small order. The keys tried are the ones where a
	// second spelling could hide, and some of every other kind.
	var keys [][]byte
	tried := map[string]bool{}
	try := func(key []byte) {
		if !tried[string(key)] {
			tried[string(key)] = true
			keys = append(keys, key)
		}
	}
	littleEndian := func(n *big.Int) []byte { return reversed(n.FillBytes(make([]byte, 32))) }
	for k := int64(-40); k <= 40; k++ {
		// From 0 to 80, and from p - 40 to 2^255 - 1, which is as far as 255
		// bits go. The nineteen values from p up are every y that is not
		// reduced.
		for _, base := range []*big.Int{big.NewInt(40), edP} {
			y := new(big.Int).Add(base, big.NewInt(k))
			if y.BitLen() > 255 {
				continue
			}
			for _, sign := range []byte{0, 0x80} {
				key := littleEndian(y)
				key[31] |= sign
				try(key)
			}
		}
	}
	for _, small := range smallOrderKeys(t) {
		// Each of the fourteen, and one bit away from it.
		try(small)
		for bit := 0; bit < 255; bit += 17 {
			key := bytes.Clone(small)
			key[bit/8] ^= 1 << (bit % 8)
			try(key)
		}
	}
	random := rand.New(rand.NewPCG(8032, 25519))
	for range 2000 {
		key := make([]byte, 32)
		for i := range key {
			key[i] = byte(random.Uint32())
		}
		try(key)
	}
	for _, v := range rfc8032Vectors {
		try(unhex(t, v.publicKey))
	}

	var small, notPoints int
	for _, key := range keys {
		_, isPoint := edDecode(key)
		if !isPoint {
			notPoints++
		}
		want := edSmallOrder(key)
		if want {
			small++
		}
		if err := parse(key); (err != nil) != want {
			t.Errorf("ParseEd25519Key(%x) = %v, and that it has small order is %v\nrule: %s", key, err, want, ruleSmall)
		}
		// The arithmetic above reads a key as crypto/ed25519 does: bytes that
		// are no point verify nothing, and the forged signature of
		// TestVerifyBundleSmallOrderKey fits no message under a point that is
		// not of small order.
		if !want {
			forged := make([]byte, 64)
			forged[0] = 1
			for i := range 16 {
				if ed25519.Verify(key, []byte{byte(i)}, forged) {
					t.Errorf("the forged signature verifies under %s, which the arithmetic says is not of small order", hex.EncodeToString(key))
				}
			}
		}
	}
	// Nothing else that was tried is of small order, and that includes every
	// y from p to 2^255 - 1 with either sign bit.
	if small != 14 {
		t.Errorf("%d of the %d keys tried have small order, want the 14", small, len(keys))
	}
	if notPoints < 500 {
		t.Errorf("only %d of the %d keys tried are not points: about half of all byte strings are not", notPoints, len(keys))
	}
}

// The two worked examples under "A secret names its signed scope" in C2.
func TestScopeWorkedExample(t *testing.T) {
	const canonical = `{"generation":1,"gid":40107,"group":"ml-research","name":"hf-token","org_id":"org-7f3k2m9xq4","readers":"group","tags":["gpu"]}`
	const scope = "sha256:132b314b71564cd1cdd2178aa4ee89c59c3d33ca0eec22f17daf1b4a90607dd6"

	// The object as C2 shows it, with its members in the order of the table.
	object := signing.Object{
		member("org_id", signing.String("org-7f3k2m9xq4")),
		member("name", signing.String("hf-token")),
		member("generation", signing.Int(1)),
		member("tags", signing.Array{signing.String("gpu")}),
		member("readers", signing.String("group")),
		member("group", signing.String("ml-research")),
		member("gid", signing.Int(40107)),
	}
	got, err := signing.Canonical(object)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if len(got) != 127 || string(got) != canonical {
		t.Fatalf("Canonical wrote %d bytes:\n%s\nwant these 127:\n%s\nrule: %s", len(got), got, canonical, ruleScope)
	}
	if got := signing.HashOf(got).String(); got != scope {
		t.Errorf("the scope is %s, want %s\nrule: %s", got, scope, ruleScope)
	}

	// The second example, a root-only secret: group and gid are null.
	const rootOnlyCanonical = `{"generation":1,"gid":null,"group":null,"name":"models-deploy-key","org_id":"org-7f3k2m9xq4","readers":"root","tags":["inference"]}`
	const rootOnlyScope = "sha256:83c52772a69f6c7d088075c83bbccdb0ae0568b3f64f74a1dd27eddece32cd0b"
	rootOnly := signing.Object{
		member("org_id", signing.String("org-7f3k2m9xq4")),
		member("name", signing.String("models-deploy-key")),
		member("generation", signing.Int(1)),
		member("tags", signing.Array{signing.String("inference")}),
		member("readers", signing.String("root")),
		member("group", signing.Null{}),
		member("gid", signing.Null{}),
	}
	got, err = signing.Canonical(rootOnly)
	if err != nil {
		t.Fatalf("Canonical of a root-only scope object: %v\nrule: %s", err, ruleScopeNull)
	}
	if len(got) != 131 || string(got) != rootOnlyCanonical {
		t.Fatalf("Canonical of a root-only scope object wrote %d bytes:\n%s\nwant these 131:\n%s\nrule: %s", len(got), got, rootOnlyCanonical, ruleScopeNull)
	}
	if scope := signing.HashOf(got).String(); scope != rootOnlyScope {
		t.Errorf("the scope of the root-only secret is %s, want %s\nrule: %s", scope, rootOnlyScope, ruleScopeNull)
	}

	// The scope object "is never stored or sent", so nothing decodes one.
	// If something tried, the nulls would stop it.
	if _, err := signing.Decode(got, strict); err == nil || !strings.Contains(err.Error(), "null, which is not allowed here") {
		t.Errorf("Decode of a root-only scope object: %v, want its nulls refused\nrule: %s", err, ruleNoNulls)
	}
}
