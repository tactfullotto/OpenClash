package proxy

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestECHDefaultHostMatch(t *testing.T) {
	st, err := newECHState(ECHConfig{Enabled: true, ConfigList: []byte{0, 1, 2, 3}})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"x.com", "api.x.com", "abs.twimg.com", "pbs.twimg.com"} {
		if !st.matches(host) {
			t.Fatalf("expected ECH match for %s", host)
		}
	}
	if st.matches("weatherkit.apple.com") {
		t.Fatal("weatherkit should not match default ECH hosts")
	}
}

func TestFragmentConn(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	fc := &fragmentConn{Conn: c1, size: 3, delay: time.Millisecond}
	done := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(c2)
		done <- b
	}()
	if _, err := fc.Write([]byte("abcdefghij")); err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()
	got := <-done
	if string(got) != "abcdefghij" {
		t.Fatalf("got %q", got)
	}
}
