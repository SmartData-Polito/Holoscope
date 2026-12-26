package main

import (
	"encoding/xml"
	"html"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

const maxNesting = 100 // open elements in a call of XML-RPC that are read

// call is a method call of XML-RPC with the text of its parameters. The text of a structure is empty.
type call struct {
	method string
	values []string
}

// readCalls returns the calls in the parameters of system.multicall, or one call with the parameters of another method.
// It reads until the first error, so a body that is cut has its first parameters.
func readCalls(body []byte, several bool) (calls []call) {
	d := xml.NewDecoder(strings.NewReader(string(body)))
	d.Strict = false
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	var open []string
	var text strings.Builder
	name, one := "", call{}
	inside := func(names ...string) bool {
		return len(open) >= len(names) && slices.Equal(open[len(open)-len(names):], names)
	}
	structures := func() (n int) {
		for _, element := range open {
			if element == "struct" {
				n++
			}
		}
		return n
	}
	for len(calls) < maxCalls && len(open) <= maxNesting {
		token, err := d.Token()
		if err != nil {
			break
		}
		switch t := token.(type) {
		case xml.StartElement:
			open = append(open, t.Name.Local)
			text.Reset()
		case xml.CharData:
			text.Write(t[:min(len(t), maxField)])
		case xml.EndElement:
			content := strings.TrimSpace(text.String())
			switch level := structures(); {
			case !several && level == 0 && inside("value") && !slices.Contains(open, "array"),
				several && level == 1 && name == "params" && inside("struct", "member", "value", "array", "data", "value"):
				one.values = append(one.values, content)
			case several && level == 1 && name == "methodName" && inside("struct", "member", "value"):
				one.method = content
			case several && level == 1 && inside("struct", "member", "name"):
				name = content
			case several && level == 1 && inside("struct"):
				calls, one = append(calls, one), call{}
			}
			if inside("struct") || inside("array") {
				text.Reset()
			}
			if len(open) > 0 {
				open = open[:len(open)-1]
			}
		}
	}
	if !several {
		calls = append(calls, one)
	}
	return calls
}

// credentials returns the user and the password in the parameters of a method. Most methods have an identifier before them.
func (c call) credentials() (user, password string) {
	at := 1
	switch {
	case c.method == "wp.getUsersBlogs":
		at = 0
	case strings.HasPrefix(c.method, "blogger.") && c.method != "blogger.getUsersBlogs" && c.method != "blogger.getUserInfo":
		at = 2
	}
	if at = min(at, len(c.values)-2); at < 0 {
		return "", ""
	}
	return c.values[at], c.values[at+1]
}

// emptyArray is the result of a call in system.multicall that finds nothing.
const emptyArray = "  <value><array><data>\n  <value><array><data>\n</data></array></value>\n</data></array></value>\n"

// results returns the results in a recorded answer to system.multicall.
func results(text string) (before string, one []string, after string) {
	before, rest, _ := strings.Cut(text, "<data>\n")
	end := strings.LastIndex(rest, "</data>")
	if end < 0 {
		return text, nil, ""
	}
	depth, start := 0, 0
	lines := strings.SplitAfter(rest[:end], "\n")
	for i, line := range lines {
		depth += strings.Count(line, "<value>") - strings.Count(line, "</value>")
		if depth == 0 && line != "" {
			one, start = append(one, strings.Join(lines[start:i+1], "")), i+1
		}
	}
	return before + "<data>\n", one, rest[end:]
}

func (s *Site) xmlrpc(r *Request, e *Event) (string, Answer) {
	named := func(name string) (string, Answer) { return name, s.answers[name] }
	if r.Method != "POST" {
		return named("xmlrpc-get")
	}
	_, method, _ := strings.Cut(string(r.Body), "<methodName>")
	method, _, closed := strings.Cut(method, "</methodName>")
	method = strings.TrimSpace(method)
	if !closed || method == "" || len(method) > 100 || strings.Contains(method, "<") {
		return named("xmlrpc-broken")
	}
	e.Action = method
	switch {
	case method == "system.listMethods":
		return named("xmlrpc-list")
	case method == "pingback.ping":
		return named("xmlrpc-pingback")
	case method == "system.multicall":
		return s.multicall(r, e)
	case !strings.Contains(s.answers["xmlrpc-list"].text(), "<string>"+method+"</string>"):
		name, a := named("xmlrpc-unknown")
		return name, a.replace("method no.such does", "method "+html.EscapeString(method)+" does")
	}
	one := readCalls(r.Body, false)[0]
	one.method = method
	if e.Username, e.Password = one.credentials(); e.Username == "" || s.login(e) == "" {
		return named("xmlrpc-login")
	}
	number := strconv.FormatInt(s.number.Add(1), 10)
	switch method {
	case "wp.getUsersBlogs", "blogger.getUsersBlogs":
		return named("xmlrpc-blogs")
	case "wp.newPost", "wp.newPage", "metaWeblog.newPost", "blogger.newPost":
		name, a := named("xmlrpc-post")
		return name, a.with(xmlOnly.ReplaceAllString(a.text(), "${1}"+number+"${2}"))
	case "wp.uploadFile", "metaWeblog.newMediaObject":
		if len(r.Files) == 0 {
			break
		}
		f := &r.Files[0]
		kind := types[ending(f.Name)]
		if kind == "" || !f.Kept {
			name, a := named("xmlrpc-upload-refused")
			text := strings.Replace(a.text(), "sample-file.php", cleanName(f.Name), 1)
			if kind != "" {
				text = strings.Replace(text, notAllowed, notWritten, 1)
			}
			return name, a.with(text)
		}
		name, a := named("xmlrpc-upload")
		text := placed(a.text(), s.store(f), f.Name)
		text = xmlNumber.ReplaceAllString(text, "${1}"+number)
		text = xmlTime.ReplaceAllString(text, "${1}"+time.Now().UTC().Format("20060102T15:04:05"))
		text = xmlSize.ReplaceAllString(text, "${1}"+strconv.FormatInt(f.Bytes, 10))
		return name, a.with(xmlType.ReplaceAllString(text, "${1}"+kind))
	}
	return named("xmlrpc-empty")
}

// multicall answers with one result for each call. After a refused login WordPress refuses the logins of all later calls.
func (s *Site) multicall(r *Request, e *Event) (string, Answer) {
	name := "xmlrpc-multicall"
	before, faults, after := results(s.answers[name].text())
	if faults == nil {
		return name, s.answers[name]
	}
	refused, accepted := faults[0], ""
	if a, ok := s.answers["xmlrpc-multicall-accepted"]; ok {
		if _, both, _ := results(a.text()); len(both) > 0 {
			accepted = both[0]
		}
	}
	a := s.answers[name].with("")
	a.lines = []string{before}
	calls := readCalls(r.Body, true)
	for i := range min(max(len(calls), strings.Count(string(r.Body), "<name>methodName</name>")), maxCalls) {
		result := refused
		if i < len(calls) && e.Login != "refused" {
			attempt := Event{}
			if attempt.Username, attempt.Password = calls[i].credentials(); attempt.Username != "" {
				user := s.login(&attempt)
				if e.Login != "accepted" || user != "" {
					e.Username, e.Password = attempt.Username, attempt.Password
				}
				if user != "" && accepted != "" {
					name, e.Login = "xmlrpc-multicall-accepted", "accepted"
					if result = accepted; calls[i].method != "wp.getUsersBlogs" {
						result = emptyArray
					}
				} else if e.Login == "" {
					e.Login = "refused"
				}
				if user == "" {
					calls = calls[:i] // no later call is accepted
				}
			}
		}
		a.lines = append(a.lines, result)
	}
	a.lines = append(a.lines, after)
	return name, a
}
