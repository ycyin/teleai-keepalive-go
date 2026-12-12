package desktop

import (
	"bytes"
	"testing"
)

func TestAESCBCText(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	plain := []byte(`{"connectToken":"abc","osType":"windows","名称":"云电脑"}`)
	enc, err := aesEncryptCBC(plain, key)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := aesDecryptCBC(enc, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("AES 往返不一致: %s", dec)
	}
}

func TestAESDecryptRejectsBadInput(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	if _, err := aesDecryptCBC("not-base64!!", key); err == nil {
		t.Fatal("非法 base64 应报错")
	}
	if _, err := aesDecryptCBC("", key); err == nil {
		t.Fatal("空密文应报错")
	}
}
