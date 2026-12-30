package certgate

import (
	"context"
	"errors"
	"fmt"
)

// PresenceProvider проверяет токен при входе и на каждом защищённом запросе.
// false, nil означает, что токена точно нет. При сбое верни ошибку.
// Проверка должна учитывать отмену ctx и допускать параллельные вызовы.
type PresenceProvider interface {
	Present(ctx context.Context, session Session) (bool, error)
}

// PresenceFunc позволяет передать обычную функцию.
type PresenceFunc func(context.Context, Session) (bool, error)

// Present проверяет, подключён ли токен сессии.
func (f PresenceFunc) Present(ctx context.Context, s Session) (bool, error) {
	return f(ctx, s)
}

var (
	errTokenAbsent         = errors.New("certgate: token absent")
	errPresenceUnavailable = errors.New("certgate: presence check unavailable")
)

func (a *Authenticator) checkPresence(ctx context.Context, s Session) error {
	if a.cfg.Presence == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, a.cfg.PresenceTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", errPresenceUnavailable, err)
	}
	present, err := a.cfg.Presence.Present(ctx, s)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errPresenceUnavailable, err)
	}
	if !present {
		return errTokenAbsent
	}
	return nil
}
