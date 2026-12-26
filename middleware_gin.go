package relintio

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// ginObsidianWriter puts the buffering writer behind gin's own interface.
//
// gin.ResponseWriter is wider than http.ResponseWriter, so the buffered writer
// cannot be assigned to c.Writer directly. Everything gin adds is left on the
// original; only the two methods that carry the body are diverted.
type ginObsidianWriter struct {
	gin.ResponseWriter

	buffered *obsidianWriter
}

func (w *ginObsidianWriter) Write(chunk []byte) (int, error) {
	return w.buffered.Write(chunk)
}

func (w *ginObsidianWriter) WriteString(text string) (int, error) {
	return w.buffered.Write([]byte(text))
}

func (w *ginObsidianWriter) WriteHeader(status int) {
	w.buffered.WriteHeader(status)
}

func GinMiddleware(agent *Agent) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Same decision path as the net/http adapter, rendered gin's way.
		switch verdict := agent.Inspect(c.Request); verdict.Kind {
		case VerdictBlock:
			c.Header("Content-Type", "text/html")
			c.String(http.StatusForbidden, blockHTML)
			c.Abort()

		case VerdictPassport:
			http.SetCookie(c.Writer, verdict.Cookie)
			c.Redirect(http.StatusFound, verdict.Location)
			c.Abort()

		case VerdictChallenge:
			c.Header("X-Relintio-Action", "challenge")
			c.Header("X-Relintio-Challenge-URL", verdict.Location)
			c.Redirect(http.StatusFound, verdict.Location)
			c.Abort()

		default:
			// Obsidian. Same reasoning as the net/http adapter: it shapes an
			// allowed response and can neither refuse nor delay one. gin writes
			// through c.Writer, so the buffering writer is installed in its
			// place and restored before the handler chain unwinds.
			layers := agent.Layers()
			ApplyObsidianHeaders(c.Writer.Header(), layers)

			injection := BuildObsidianInjection(layers)

			if injection == "" || isStaticAssetPath(c.Request.URL.Path) {
				c.Next()

				return
			}

			original := c.Writer
			shaping := &ginObsidianWriter{
				ResponseWriter: original,
				buffered:       &obsidianWriter{ResponseWriter: original, injection: injection},
			}
			c.Writer = shaping
			c.Next()
			shaping.buffered.flush()
			c.Writer = original
		}
	}
}
