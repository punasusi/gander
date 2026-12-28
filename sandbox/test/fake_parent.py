"""Stands in for a parent goose's model in tests: an OpenAI-style chat endpoint that asks
for one `delegate` call with the task given on the command line, then repeats back the
last message it was shown, so a test can see what reached the parent.

usage: fake_parent.py <port> <task>
"""
import http.server
import json
import sys

PORT, TASK = int(sys.argv[1]), sys.argv[2]


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"data":[{"id":"gpt-4o"}]}')

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["content-length"])))
        tools = [t.get("function", t).get("name", "") for t in request.get("tools", [])]
        messages = request.get("messages", [])
        delegated = any(m.get("role") == "tool" for m in messages)
        delegate = next((name for name in tools if "delegate" in name), None)
        if delegated:
            last = messages[-1].get("content")
            last = last if isinstance(last, str) else json.dumps(last)
            delta, finish = {"role": "assistant", "content": "PARENT-SAW: " + last}, "stop"
        elif delegate:
            call = {"name": delegate, "arguments": json.dumps({"instructions": TASK})}
            delta = {"role": "assistant", "content": None, "tool_calls": [
                {"index": 0, "id": "call_1", "type": "function", "function": call}]}
            finish = "tool_calls"
        else:
            delta, finish = {"role": "assistant", "content": "ok"}, "stop"
        chunk = {"id": "x", "object": "chat.completion.chunk", "created": 0, "model": "gpt-4o"}
        usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        for event in (
            {**chunk, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
            {**chunk, "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]},
            {**chunk, "choices": [], "usage": usage},
        ):
            self.wfile.write(b"data: " + json.dumps(event).encode() + b"\n\n")
        self.wfile.write(b"data: [DONE]\n\n")


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
