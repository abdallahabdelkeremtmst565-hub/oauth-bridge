package main

import (
	"fmt"
	"os"
	"testing"
)

// Dumps matrices so the Python reference can compare them (go test -run TestQRDump).
func TestQRDump(t *testing.T) {
	if os.Getenv("QR_DUMP") == "" {
		t.Skip("set QR_DUMP=dir")
	}
	for i, s := range []string{"hi", "http://192.168.1.23:43617/" + string(make([]byte, 0)) + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		m, err := qrMatrix(s)
		if err != nil {
			t.Fatal(err)
		}
		f, _ := os.Create(fmt.Sprintf("%s/qr%d.txt", os.Getenv("QR_DUMP"), i))
		fmt.Fprintln(f, s)
		for _, r := range m {
			for _, v := range r {
				if v {
					fmt.Fprint(f, "1")
				} else {
					fmt.Fprint(f, "0")
				}
			}
			fmt.Fprintln(f)
		}
		f.Close()
	}
}
