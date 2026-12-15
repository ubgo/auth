// Module publicsuffix tells a real top-level domain from an invented one,
// from the public suffix list. A separate module so golang.org/x/net
// reaches only the apps that check addresses this way.
module github.com/ubgo/auth/contrib/publicsuffix

go 1.25.0

require golang.org/x/net v0.58.0

require golang.org/x/text v0.41.0 // indirect
