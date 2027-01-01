package main

import (
	"golang.org/x/net/dns/dnsmessage"
	"testing"
)

func TestSample(t *testing.T) {
	name := dnsmessage.MustNewName("www.example.")
	edge := dnsmessage.MustNewName("edge.example.")
	q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	alias := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: edge}}
	addr := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: edge, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{}}
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: 42, Response: true}, Questions: []dnsmessage.Question{q}, Answers: []dnsmessage.Resource{addr, alias}}
	check := func(m dnsmessage.Message, want string) {
		t.Helper()
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if got := sampleSummary(b, 42, q, 7); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	check(reply, "ok 1 7 1")
	bad := "failed 0 7 null"
	for _, mutate := range []func(*dnsmessage.Message){
		func(m *dnsmessage.Message) { m.ID++ },
		func(m *dnsmessage.Message) { m.Truncated = true },
		func(m *dnsmessage.Message) { m.Response = false },
		func(m *dnsmessage.Message) { m.Questions = nil },
		func(m *dnsmessage.Message) { m.Answers = []dnsmessage.Resource{addr} },
		func(m *dnsmessage.Message) { m.Answers = append(m.Answers, alias) },
		func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: name}}}
		},
	} {
		m := reply
		mutate(&m)
		check(m, bad)
	}
	reply.Answers = nil
	check(reply, "empty 0 7 0")
	reply.RCode = dnsmessage.RCodeNameError
	check(reply, "nxdomain 0 7 null")
	reply.RCode = dnsmessage.RCodeRefused
	check(reply, "refused 0 7 null")
	reply.RCode = dnsmessage.RCodeSuccess
	q.Type = dnsmessage.TypeAAAA
	reply.Questions[0] = q
	reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AAAAResource{}}}
	check(reply, "ok 1 7 0")
	if sampleSummary([]byte{0}, 42, q, 7) != bad {
		t.Fatal("short response accepted")
	}
}
