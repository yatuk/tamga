package classifier

import (
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	pb "github.com/yatuk/tamga/proto/classifier/v1"
)

// stubDNS answers A queries with 127.0.0.1, AAAA queries with no address,
// and never answers anything else: the way Docker Desktop's resolver treats
// the TXT query for _grpc_config.<name>, which it forwards to the host and
// gives up on after eight seconds.
func stubDNS(t *testing.T) (addr string, txt *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	txt = new(atomic.Int32)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			if len(q) < 12 {
				continue
			}
			// The question: labels up to the zero byte, then type and class.
			end := 12
			for end < len(q) && q[end] != 0 {
				end += int(q[end]) + 1
			}
			end++
			if end+4 > len(q) {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[end:])
			question := q[12 : end+4]
			const typeA, typeAAAA, typeTXT = 1, 28, 16
			if qtype == typeTXT {
				txt.Add(1)
			}
			if qtype != typeA && qtype != typeAAAA {
				continue // no answer, as the resolver that times out
			}
			resp := make([]byte, 12, 64)
			copy(resp, q[:2])                            // id
			binary.BigEndian.PutUint16(resp[2:], 0x8180) // response, recursion available
			binary.BigEndian.PutUint16(resp[4:], 1)      // one question
			resp = append(resp, question...)
			if qtype == typeA {
				binary.BigEndian.PutUint16(resp[6:], 1) // one answer
				resp = append(resp, 0xc0, 0x0c, 0, typeA, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
			}
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String(), txt
}

// The proxy's clients do not ask DNS for a service config. grpc-go's DNS
// resolver otherwise looks up a TXT record for _grpc_config.<host> and
// connects only when that answers; on Docker Desktop it takes eight seconds
// to fail, longer than the proxy's deadline for a classifier call, so no
// call on a new connection got through.
func TestClient_DoesNotWaitForADNSServiceConfig(t *testing.T) {
	dnsAddr, txt := stubDNS(t)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterClassifierServiceServer(srv, &limitService{})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	_, port, _ := net.SplitHostPort(lis.Addr().String())

	c, err := NewClient("dns://" + dnsAddr + "/classifier.test:" + port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := c.Score(ctx, "r", []string{"hello"}); err != nil {
		t.Fatalf("a call through a resolver that does not answer TXT queries: %v after %v (TXT queries: %d)", err, time.Since(start).Round(time.Millisecond), txt.Load())
	}
	if n := txt.Load(); n != 0 {
		t.Errorf("the client asked DNS for a service config %d times", n)
	}
}
