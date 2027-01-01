package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// One read-only UDP sample. The private name is supplied on stdin, never in
// process arguments. The bridge receives only result, count, latency and hops.
func sample(in io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(in, 262))
	if err != nil {
		return "", err
	}
	name, family, ok := strings.Cut(strings.TrimSuffix(string(raw), "\n"), " ")
	if !ok || len(name) > 254 || !regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.){2,}$`).MatchString(name) {
		return "", errors.New("invalid sample name")
	}
	qt := dnsmessage.TypeA
	if family == "AAAA" {
		qt = dnsmessage.TypeAAAA
	} else if family != "A" {
		return "", errors.New("invalid sample type")
	}
	dn, err := dnsmessage.NewName(name)
	if err != nil {
		return "", err
	}
	var id [2]byte
	if _, err = rand.Read(id[:]); err != nil {
		return "", err
	}
	q := dnsmessage.Question{Name: dn, Type: qt, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	b, err := msg.Pack()
	if err != nil {
		return "", err
	}
	start := time.Now()
	conn, err := net.DialTimeout("udp4", "127.0.0.1:53", time.Second)
	if err != nil {
		return "failed 0 null null", nil
	}
	defer conn.Close()
	if err = conn.SetDeadline(start.Add(2 * time.Second)); err != nil {
		return "", err
	}
	if _, err = conn.Write(b); err != nil {
		return "failed 0 null null", nil
	}
	packet := make([]byte, 65535)
	n, err := conn.Read(packet)
	ms := time.Since(start).Milliseconds()
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Sprintf("timeout 0 %d null", ms), nil
	}
	if err != nil {
		return "failed 0 null null", nil
	}
	return sampleSummary(packet[:n], msg.ID, q, ms), nil
}

func sampleSummary(packet []byte, id uint16, q dnsmessage.Question, ms int64) string {
	bad := fmt.Sprintf("failed 0 %d null", ms)
	var r dnsmessage.Message
	if r.Unpack(packet) != nil || r.ID != id || !r.Response || r.OpCode != 0 || r.Truncated || len(r.Questions) != 1 || r.Questions[0] != q {
		return bad
	}
	switch r.RCode {
	case dnsmessage.RCodeNameError:
		return fmt.Sprintf("nxdomain 0 %d null", ms)
	case dnsmessage.RCodeRefused:
		return fmt.Sprintf("refused 0 %d null", ms)
	case dnsmessage.RCodeSuccess:
	default:
		return bad
	}
	aliases := make(map[string]string)
	counts := make(map[string]int)
	total := 0
	for _, rr := range r.Answers {
		if rr.Header.Class != dnsmessage.ClassINET {
			return bad
		}
		owner := strings.ToLower(rr.Header.Name.String())
		switch rr.Header.Type {
		case dnsmessage.TypeCNAME:
			if aliases[owner] != "" {
				return bad
			}
			aliases[owner] = strings.ToLower(rr.Body.(*dnsmessage.CNAMEResource).CNAME.String())
		case q.Type:
			counts[owner]++
			total++
		default:
			return bad
		}
	}
	owner := strings.ToLower(q.Name.String())
	hops := 0
	for aliases[owner] != "" {
		if counts[owner] != 0 || hops >= 16 {
			return bad
		}
		owner = aliases[owner]
		hops++
	}
	if hops != len(aliases) || counts[owner] != total || total > 4096 {
		return bad
	}
	result := "ok"
	if total == 0 {
		result = "empty"
	}
	return fmt.Sprintf("%s %d %d %d", result, total, ms, hops)
}
