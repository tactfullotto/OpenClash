package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"sync"
)

// bufConn is a net.Conn whose reads go through a bufio.Reader, so bytes that
// were already buffered or peeked are not lost.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *bufConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// chanListener is a net.Listener fed by the CONNECT handler, letting a single
// http.Server serve every intercepted connection.
type chanListener struct {
	addr   net.Addr
	ch     chan net.Conn
	once   sync.Once
	closed chan struct{}
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{addr: addr, ch: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) push(c net.Conn) error {
	select {
	case l.ch <- c:
		return nil
	case <-l.closed:
		return net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

// copyBufPool implements httputil.BufferPool with reusable 32 KiB buffers.
type copyBufPool struct {
	pool sync.Pool
}

const copyBufSize = 32 * 1024

var globalBufferPool = &copyBufPool{
	pool: sync.Pool{
		New: func() any {
			b := make([]byte, copyBufSize)
			return &b
		},
	},
}

func (p *copyBufPool) Get() []byte {
	return *p.pool.Get().(*[]byte)
}

func (p *copyBufPool) Put(b []byte) {
	if cap(b) < copyBufSize {
		return
	}
	b = b[:copyBufSize]
	p.pool.Put(&b)
}

// pipe copies data in both directions until either side is done.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		buf := globalBufferPool.Get()
		defer globalBufferPool.Put(buf)
		_, err := io.CopyBuffer(dst, src, buf)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		if err != nil && !errors.Is(err, net.ErrClosed) {
			_ = src.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
