package main

import (
	"cmp"
	"os"

	"github.com/compliance-framework/ccf-plugin-harness/internal/emuvars"
)

// clientFile gives the file with the credentials of a client that signs a JWT: a copy with the token address of this proxy,
// in a folder of its own that removeClientFile takes away. It leads to the vendor's address only where the proxy stands
// before that. It is empty when the client has no such file.
func (s *session) clientFile() (string, error) {
	call := s.folder.SignIn.JWT
	if call == nil || s.creds == nil || s.creds.JWT == nil || s.creds.JWT.CredentialsFile == "" {
		return "", nil
	}
	var err error
	if s.clientDir, err = os.MkdirTemp("", "harness-client-"); err != nil { // with the mode 0700
		return "", err
	}
	return s.creds.WriteClientFile(s.clientDir, emuvars.TokenURL(call, cmp.Or(s.public, s.URL()), s.forward))
}

// leadsToTheVendor tells whether that file has the vendor's token address. In forward mode the proxy stands before it, and
// --forward cannot be empty.
func (s *session) leadsToTheVendor() bool { return s.forward && s.folder.SignIn.JWT.Op != "" }

// sayClientFile makes that file for clients that somebody else starts.
func (s *session) sayClientFile() error {
	file, err := s.clientFile()
	if err != nil || file == "" {
		return err
	}
	has := "the token address of this proxy"
	if s.leadsToTheVendor() {
		has = "the vendor's own token address, " + s.folder.SignIn.JWT.TokenURL + ", as it is: the client needs HTTPS_PROXY=" + s.ForwardURL()
	}
	s.say("a client that reads a credentials file gets " + file + ", which has " + has + ". It goes when the proxy ends, and the one beside creds.json leads nowhere")
	return nil
}

// removeClientFile takes away what clientFile wrote.
func (s *session) removeClientFile() {
	if s.clientDir == "" {
		return
	}
	if err := os.RemoveAll(s.clientDir); err != nil {
		s.say("warning: the copy of the credentials is still there: " + err.Error())
	}
}
