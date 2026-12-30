package certgate

import (
	"context"
	"time"

	"github.com/gin-gonic/gin"
)

// Metrics получает только название проверки, результат и длительность.
type Metrics interface {
	Observe(operation, result string, elapsed time.Duration)
}

// Tracer создаёт дочерний спан на время проверки.
type Tracer interface {
	Start(ctx context.Context, operation string) (context.Context, func(result string))
}

type resultKey struct{}

func markFailure(c *gin.Context, kind FailureKind) {
	if result, ok := c.Request.Context().Value(resultKey{}).(*string); ok {
		*result = string(kind)
	}
}

// Время работы обработчика приложения сюда не входит.
func (a *Authenticator) observe(operation string, check gin.HandlerFunc) gin.HandlerFunc {
	if a.cfg.Metrics == nil && a.cfg.Tracer == nil {
		return check
	}
	return func(c *gin.Context) {
		start := time.Now()
		parent := c.Request.Context()
		ctx := parent
		var finish func(string)
		if a.cfg.Tracer != nil {
			ctx, finish = a.cfg.Tracer.Start(ctx, operation)
		}
		result := "ok"
		c.Request = c.Request.WithContext(context.WithValue(ctx, resultKey{}, &result))
		completed := false
		defer func() {
			if !completed {
				result = string(FailureInternal)
			}
			if data, ok := c.Request.Context().Value(authContextKey{}).(*authContext); ok {
				parent = context.WithValue(parent, authContextKey{}, data)
			}
			c.Request = c.Request.WithContext(parent)
			if finish != nil {
				finish(result)
			}
			if a.cfg.Metrics != nil {
				a.cfg.Metrics.Observe(operation, result, time.Since(start))
			}
		}()
		check(c)
		completed = true
	}
}
