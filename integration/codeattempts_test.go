package integration

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth"
)

// TestCodeAttempts_ConcurrentGuessesCannotPassTheCap fires many wrong guesses
// at one code at once, half inside a transaction as an operation runs them,
// half without one, and checks the code was compared at most maxAttempts
// times: each comparison counts one attempt, and a guess that arrives while
// another is being compared is refused without a comparison. Before the
// guard every guess read the same count before any increment landed, so the
// cap of 5 let through as many guesses as the burst held.
func TestCodeAttempts_ConcurrentGuessesCannotPassTheCap(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		const (
			maxAttempts = 5
			guesses     = 64
			subject     = "race-subject"
		)
		ctx := context.Background()
		a := coreAuth(t, e, nil)
		code := must[string](t)(a.IssueCode(ctx, corePurpose, subject, time.Hour))
		wrong := "000000"
		if code == wrong {
			wrong = "111111"
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, guesses)
		for i := range guesses {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if i%2 == 0 {
					errs <- a.PeekCode(ctx, corePurpose, subject, wrong, maxAttempts)
					return
				}
				errs <- a.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
					return a.PeekCode(ctx, corePurpose, subject, wrong, maxAttempts)
				})
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if !errors.Is(err, auth.ErrCodeInvalid) {
				t.Fatalf("a wrong guess answered %v, want ErrCodeInvalid", err)
			}
		}

		var attempts int
		if err := e.db.QueryRow("SELECT attempts FROM " + a.TableName(auth.TableCode) + " WHERE subject = '" + subject + "'").Scan(&attempts); err != nil {
			t.Fatal(err)
		}
		if attempts > maxAttempts {
			t.Fatalf("%d concurrent wrong guesses were compared %d times, want at most %d", guesses, attempts, maxAttempts)
		}
		// The burst spent at most the cap; the remaining tries are still the
		// owner's, and once they are spent the right code is refused.
		for range maxAttempts - attempts {
			if err := a.PeekCode(ctx, corePurpose, subject, wrong, maxAttempts); !errors.Is(err, auth.ErrCodeInvalid) {
				t.Fatalf("a later wrong guess: %v", err)
			}
		}
		if err := a.CheckCode(ctx, corePurpose, subject, code, maxAttempts); !errors.Is(err, auth.ErrCodeInvalid) {
			t.Fatalf("the right code after %d wrong guesses: %v, want ErrCodeInvalid", maxAttempts, err)
		}
	})
}

// TestCodeAttempts_OneTransactionMayCheckTwice: the guard is re-entrant for
// the transaction that holds it, so an operation that peeks at a code and then
// spends it in the same call still works.
func TestCodeAttempts_OneTransactionMayCheckTwice(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a := coreAuth(t, e, nil)
		code := must[string](t)(a.IssueCode(ctx, corePurpose, "twice", time.Hour))
		err := a.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
			if err := a.PeekCode(ctx, corePurpose, "twice", code, 0); err != nil {
				return err
			}
			return a.CheckCode(ctx, corePurpose, "twice", code, 0)
		})
		if err != nil {
			t.Fatalf("peek then check in one transaction: %v", err)
		}
		if err := a.PeekCode(ctx, corePurpose, "twice", code, 0); !errors.Is(err, auth.ErrCodeInvalid) {
			t.Fatalf("the spent code: %v, want ErrCodeInvalid", err)
		}
	})
}

// TestCodeAttempts_CountSurvivesAHangUp: a wrong guess is counted even when
// the request's context ends before the count is written (the client hung
// up once its guess was compared), so hanging up is not a free guess.
func TestCodeAttempts_CountSurvivesAHangUp(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		const subject = "hang-up"
		a := coreAuth(t, e, nil)
		code := must[string](t)(a.IssueCode(context.Background(), corePurpose, subject, time.Hour))
		wrong := "000000"
		if code == wrong {
			wrong = "111111"
		}
		ctx, cancel := context.WithCancel(context.Background())
		err := a.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
			err := a.CheckCode(ctx, corePurpose, subject, wrong, 0)
			cancel() // the client hangs up before the transaction ends
			return err
		})
		if !errors.Is(err, auth.ErrCodeInvalid) {
			t.Fatalf("wrong guess: %v, want ErrCodeInvalid", err)
		}
		var attempts int
		if err := e.db.QueryRow("SELECT attempts FROM " + a.TableName(auth.TableCode) + " WHERE subject = '" + subject + "'").Scan(&attempts); err != nil {
			t.Fatal(err)
		}
		if attempts != 1 {
			t.Fatalf("attempts after a guess whose client hung up = %d, want 1", attempts)
		}
	})
}
