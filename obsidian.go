package relintio

// The Obsidian output layer: the half of the protection that shapes a response
// rather than deciding about a request.
//
// It can neither block nor delay anything. It runs after a request has already
// been allowed, on a response body that already exists, and every failure path
// in it returns the body untouched.
//
// WHAT THIS RUNTIME CAN DO. The net/http and gin adapters own the response, so
// this agent applies the injection to HTML bodies itself and reports the
// capability as "body". A runtime that could not reach a body would report
// "headers" or "none" instead; what it may not do is accept the policy and
// silently ignore it.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

// ObsidianCapability is what a runtime can do with the layer.
const (
	// ObsidianBody: the injection is applied to HTML response bodies here.
	ObsidianBody = "body"
	// ObsidianHeaders: the security headers are set and the body is out of reach.
	ObsidianHeaders = "headers"
	// ObsidianNone: neither, and the injection is published for an embedder.
	ObsidianNone = "none"
)

// obsidianBodyLimit bounds what is buffered before injection.
//
// A response larger than this is streamed through untouched rather than held in
// memory. Obsidian protects a rendered page; a multi-megabyte download is not
// one, and buffering it to find out would be a memory cost paid on traffic the
// layer has no interest in.
const obsidianBodyLimit = 2 * 1024 * 1024

// camouflageToken is the character set a class name may use. A malformed policy
// cannot put anything but a class name into a script tag.
var camouflageToken = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)

// ObsidianCapability reports what this agent can do with the layer, so an
// embedder can surface it and a customer is never left assuming coverage.
func (a *Agent) ObsidianCapability() string {
	return ObsidianBody
}

// ObsidianInjection is the markup this policy asks to be appended to a page.
//
// Empty when there is nothing to inject, and an empty injection is never
// written into a response. Exported because a runtime that cannot reach a body
// still has to be able to hand it to whatever can.
func (a *Agent) ObsidianInjection() string {
	a.mu.RLock()
	layers := a.layers
	a.mu.RUnlock()

	return BuildObsidianInjection(layers)
}

// BuildObsidianInjection assembles the anchor and the script tag.
func BuildObsidianInjection(layers *Layers) string {
	if layers == nil || !layers.ObsidianActive {
		return ""
	}

	var parts []string

	// The invisible trap link. Its path is this licence's own and arrives in
	// the policy, so nothing is planted until a policy carrying one has synced.
	if layers.HoneypotPlantPath != "" {
		parts = append(parts, `<a href="`+escapeAttribute(layers.HoneypotPlantPath)+
			`" style="position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden;opacity:0;pointer-events:none" tabindex="-1" aria-hidden="true">&nbsp;</a>`)
	}

	var js strings.Builder

	if layers.GuardRightClick {
		js.WriteString("document.addEventListener('contextmenu',function(e){e.preventDefault();});")
	}

	if layers.GuardDevtools {
		js.WriteString("document.onkeydown=function(e){if(e.keyCode==123||(e.ctrlKey&&e.shiftKey&&e.keyCode=='I'.charCodeAt(0))||(e.ctrlKey&&e.shiftKey&&e.keyCode=='J'.charCodeAt(0))||(e.ctrlKey&&e.keyCode=='U'.charCodeAt(0)))return false;};")
	}

	if layers.GuardCopy {
		js.WriteString("document.addEventListener('copy',function(e){try{var t=(e.clipboardData||window.clipboardData);if(!t)return;var s=window.getSelection?String(window.getSelection()):'';if(!s)return;t.setData('text/plain',s+'\\n\\n[Protected by Relintio]');e.preventDefault();}catch(_e){}});")
	}

	aggressive := strings.EqualFold(layers.ObsidianMode, "aggressive")

	if layers.ObsidianText && aggressive {
		js.WriteString("(function(){function s(n){if(n.nodeType===3){n.nodeValue=n.nodeValue.split('').join('\\u200C');}else if(n.nodeType===1&&n.tagName!=='SCRIPT'&&n.tagName!=='STYLE'){for(var i=0;i<n.childNodes.length;i++){s(n.childNodes[i]);}}}window.addEventListener('load',function(){try{s(document.body);}catch(_e){}},{once:true});})();")
	}

	// Without tokens there is nothing to spray, so the layer is left out rather
	// than run with names taken from a package anyone can read.
	if layers.ObsidianCSS {
		if tokens := camouflageTokenJSON(layers.CamouflageTokens); tokens != "" {
			if aggressive {
				js.WriteString("(function(){function run(){try{var n=" + tokens + ";var all=document.querySelectorAll('*');for(var j=0;j<all.length;j++){all[j].classList.add(n[Math.floor(Math.random()*n.length)]);}}catch(_e){}}window.addEventListener('load',function(){setTimeout(run,50);},{once:true});})();")
			} else {
				js.WriteString("(function(){function run(){try{var roots=['#app','#__next','[data-reactroot]'];for(var i=0;i<roots.length;i++){if(document.querySelector(roots[i]))return;}var n=" + tokens + ";var all=document.querySelectorAll('*');for(var j=0;j<all.length;j++){all[j].classList.add(n[Math.floor(Math.random()*n.length)]);}}catch(_e){}}if('requestIdleCallback' in window){requestIdleCallback(run,{timeout:1200});}else{window.addEventListener('load',function(){setTimeout(run,250);});}})();")
			}
		}
	}

	if js.Len() > 0 {
		parts = append(parts, `<script id="relintio-obsidian">(function(){try{`+js.String()+`}catch(_e){}})();</script>`)
	}

	return strings.Join(parts, "")
}

// camouflageTokenJSON is the policy's tokens as a JavaScript array literal, or
// "" when the policy carries none this agent will use.
func camouflageTokenJSON(tokens []string) string {
	safe := make([]string, 0, len(tokens))

	for _, token := range tokens {
		if camouflageToken.MatchString(token) {
			safe = append(safe, token)
		}
	}

	if len(safe) == 0 {
		return ""
	}

	encoded, err := json.Marshal(safe)
	if err != nil {
		return ""
	}

	return string(encoded)
}

// escapeAttribute is the small amount of escaping a path needs to sit inside a
// double-quoted HTML attribute.
func escapeAttribute(value string) string {
	replacer := strings.NewReplacer("&", "&amp;", `"`, "&quot;", "<", "&lt;", ">", "&gt;")

	return replacer.Replace(value)
}

// ApplyObsidianHeaders sets the response headers the policy asks for. Separate
// from the body work because a runtime that cannot reach a body can still do
// this much, and doing part of the layer is better than reporting none of it.
func ApplyObsidianHeaders(header http.Header, layers *Layers) {
	if layers == nil || !layers.ObsidianActive || !layers.ObsidianHeaders {
		return
	}

	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "SAMEORIGIN")
	header.Set("X-XSS-Protection", "1; mode=block")
}

// InjectObsidian appends the injection to an HTML body.
//
// Returns the body untouched for anything that is not HTML, for a body over the
// buffering ceiling, and for an empty injection. The insertion point is the last
// </body>, and a body without one gets the injection appended, which is what
// every other runtime on the fleet does.
func InjectObsidian(body []byte, contentType string, injection string) []byte {
	if injection == "" || len(body) == 0 || len(body) > obsidianBodyLimit {
		return body
	}

	if !strings.Contains(strings.ToLower(contentType), "text/html") {
		return body
	}

	marker := []byte("</body>")
	lowered := bytes.ToLower(body)

	if at := bytes.LastIndex(lowered, marker); at >= 0 {
		shaped := make([]byte, 0, len(body)+len(injection))
		shaped = append(shaped, body[:at]...)
		shaped = append(shaped, injection...)

		return append(shaped, body[at:]...)
	}

	return append(append([]byte{}, body...), injection...)
}

// obsidianWriter buffers a response so the injection can be appended to it.
//
// Buffering is conditional and decided on the first write: a response that is
// not HTML, or that is compressed, is passed straight through, so the cost is
// paid only by the documents the layer actually shapes. Content-Length is
// rewritten on flush, because a stale one truncates the page in the browser.
type obsidianWriter struct {
	http.ResponseWriter

	injection string
	buffer    bytes.Buffer
	buffering bool
	decided   bool
	status    int
	wrote     bool
}

func (w *obsidianWriter) WriteHeader(status int) {
	w.status = status
	w.decide()

	if !w.buffering {
		w.wrote = true
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *obsidianWriter) decide() {
	if w.decided {
		return
	}

	w.decided = true

	header := w.Header()
	encoding := strings.ToLower(header.Get("Content-Encoding"))

	// A compressed body cannot have markup spliced into it, and a response
	// already committed to a length we are about to change is one we would
	// truncate.
	if encoding != "" && encoding != "identity" {
		return
	}

	w.buffering = strings.Contains(strings.ToLower(header.Get("Content-Type")), "text/html")
}

func (w *obsidianWriter) Write(chunk []byte) (int, error) {
	w.decide()

	if !w.buffering {
		if !w.wrote {
			w.wrote = true

			if w.status == 0 {
				w.status = http.StatusOK
			}

			w.ResponseWriter.WriteHeader(w.status)
		}

		return w.ResponseWriter.Write(chunk)
	}

	// Past the ceiling the buffer is released and the layer gives up on this
	// response rather than growing without bound.
	if w.buffer.Len()+len(chunk) > obsidianBodyLimit {
		w.buffering = false
		pending := w.buffer.Bytes()
		w.buffer = bytes.Buffer{}

		if !w.wrote {
			w.wrote = true

			if w.status == 0 {
				w.status = http.StatusOK
			}

			w.ResponseWriter.WriteHeader(w.status)
		}

		if len(pending) > 0 {
			if _, err := w.ResponseWriter.Write(pending); err != nil {
				return 0, err
			}
		}

		return w.ResponseWriter.Write(chunk)
	}

	return w.buffer.Write(chunk)
}

// flush writes the shaped body. Safe to call when nothing was buffered.
func (w *obsidianWriter) flush() {
	if !w.buffering {
		if !w.wrote && w.status != 0 {
			w.wrote = true
			w.ResponseWriter.WriteHeader(w.status)
		}

		return
	}

	shaped := InjectObsidian(w.buffer.Bytes(), w.Header().Get("Content-Type"), w.injection)

	if w.Header().Get("Content-Length") != "" {
		w.Header().Set("Content-Length", itoa(len(shaped)))
	}

	if w.status == 0 {
		w.status = http.StatusOK
	}

	w.wrote = true
	w.ResponseWriter.WriteHeader(w.status)
	_, _ = w.ResponseWriter.Write(shaped)
}

// itoa without importing strconv for one call site.
func itoa(value int) string {
	if value == 0 {
		return "0"
	}

	digits := [20]byte{}
	at := len(digits)

	for value > 0 {
		at--
		digits[at] = byte('0' + value%10)
		value /= 10
	}

	return string(digits[at:])
}
