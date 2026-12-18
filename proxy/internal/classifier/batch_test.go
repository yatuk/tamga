package classifier

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/yatuk/tamga/proto/classifier/v1"
)

// limitService refuses calls with more texts than the real service takes,
// and scores each text by its length so the order of the answers shows.
type limitService struct {
	pb.UnimplementedClassifierServiceServer
	calls atomic.Int32
}

func (s *limitService) Classify(_ context.Context, req *pb.ClassifyRequest) (*pb.ClassifyResponse, error) {
	s.calls.Add(1)
	if len(req.Texts) > 64 {
		return nil, status.Error(codes.ResourceExhausted, "too much text in one call")
	}
	resp := &pb.ClassifyResponse{Model: "m"}
	for _, t := range req.Texts {
		resp.Scores = append(resp.Scores, float32(len(t))/1000)
		resp.Truncated = append(resp.Truncated, false)
	}
	return resp, nil
}

func (s *limitService) ClassifyTopics(_ context.Context, req *pb.TopicsRequest) (*pb.TopicsResponse, error) {
	s.calls.Add(1)
	if len(req.Texts) > 32 {
		return nil, status.Error(codes.InvalidArgument, "too many texts")
	}
	resp := &pb.TopicsResponse{}
	for _, t := range req.Texts {
		r := &pb.TopicScores{}
		for range req.Topics {
			r.Scores = append(r.Scores, float32(len(t))/1000)
		}
		resp.Results = append(resp.Results, r)
	}
	return resp, nil
}

func startLimit(t *testing.T) (*Client, *limitService) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	svc := &limitService{}
	srv := grpc.NewServer()
	pb.RegisterClassifierServiceServer(srv, svc)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	c, err := NewClient(lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, svc
}

// texts returns n texts of lengths 1..n.
func texts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%*s", i+1, "x")
	}
	return out
}

// A coding agent's request can hold more short segments than the service
// takes in one call; the client asks in batches instead of being refused.
func TestClient_ScoresMoreTextsThanOneCallTakes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, svc := startLimit(t)
	in := texts(150)
	res, err := c.Score(ctx, "r", in)
	if err != nil {
		t.Fatalf("score: %v", err)
	}
	if len(res) != len(in) {
		t.Fatalf("%d results for %d texts", len(res), len(in))
	}
	for i, r := range res {
		if want := float64(float32(i+1) / 1000); r.Score != want {
			t.Fatalf("result %d: score %v, want %v (answers out of order)", i, r.Score, want)
		}
	}
	if got := svc.calls.Load(); got != 3 {
		t.Fatalf("%d calls, want 3 of at most 64 texts", got)
	}
}

func TestClient_ScoresMoreTopicTextsThanOneCallTakes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, svc := startLimit(t)
	in := texts(70)
	res, err := c.ScoreTopics(ctx, "r", in, []string{"a", "b"})
	if err != nil {
		t.Fatalf("score topics: %v", err)
	}
	if len(res) != len(in) {
		t.Fatalf("%d results for %d texts", len(res), len(in))
	}
	for i, r := range res {
		if want := float64(float32(i+1) / 1000); r.Scores[0] != want {
			t.Fatalf("result %d: score %v, want %v", i, r.Scores[0], want)
		}
	}
	if got := svc.calls.Load(); got != 3 {
		t.Fatalf("%d calls, want 3 of at most 32 texts", got)
	}
}
