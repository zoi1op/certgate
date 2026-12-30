package certgate

import "github.com/gin-gonic/gin"

// SecureHeaders вешает базовые заголовки безопасности и запрет кеширования.
// Вешай на роуты с логином, панелью и API, чтобы прокси/браузер не кешировали сессию.
func SecureHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		h := c.Writer.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Pragma", "no-cache")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		c.Next()
	}
}
