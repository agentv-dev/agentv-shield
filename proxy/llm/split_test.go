package llm

import "testing"

func TestSSESplitAtEveryByte(t *testing.T) {
	s := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-5-5\",\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":7}}\n\n"
	for cut := 1; cut < len(s); cut++ {
		ep, _ := Detect("api.anthropic.com", "/v1/messages")
		p := NewParser(ep, "text/event-stream")
		p.Feed([]byte(s[:cut]))
		p.Feed([]byte(s[cut:]))
		r := p.Close()
		if r.Usage.Output != 7 || r.StopReason != "end_turn" {
			t.Fatalf("cut %d: %+v", cut, r)
		}
	}
}
