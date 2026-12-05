package smtpmail_test

import (
	"os"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/contrib/smtpmail"
	"github.com/ubgo/auth/plugin/email"
)

// The email plugin sending through a provider's SMTP server over STARTTLS
// on port 587. The password comes from the environment (or a secret
// store), never from a file in the repository.
func Example() {
	mailer, err := smtpmail.New(smtpmail.Config{
		Host:     "smtp.example.com",
		Username: "apikey",
		Password: os.Getenv("SMTP_PASSWORD"),
		From:     "Acme <no-reply@acme.example.com>",
	})
	if err != nil {
		panic(err)
	}
	_ = auth.WithPlugins(email.New(email.Login(), email.Recover(), email.WithMailer(mailer)))
	// Output:
}
