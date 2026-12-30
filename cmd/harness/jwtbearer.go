package main

import (
	"cmp"
	"errors"
	"os"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// jwtVariables adds what a command needs to sign in with a signed JWT.
func (s *session) jwtVariables(set map[string]string) error {
	call, client := s.folder.SignIn.JWT, s.creds.JWT
	if call == nil || client == nil { // the folder has nothing yet
		return nil
	}
	if client.CredentialsFile == "" {
		if set["EMU_CLIENT_ID"] != "" {
			return errors.New("the plan has both " + contract.AuthOAuth2 + " and " + contract.AuthJWTBearer + " with a key alone, and there is one EMU_CLIENT_ID: a command can have the client of one of them")
		}
		key, err := s.creds.WriteClientFile("", "") // it is where the emulator wrote it
		if err != nil {
			return err
		}
		set["EMU_CLIENT_ID"], set["EMU_CLIENT_KEY_ID"], set["EMU_CLIENT_KEY_FILE"] = client.ClientID, client.KeyID, key
		if call.Op != "" {
			set["EMU_TOKEN_URL"] = s.URL() + call.Path
		}
		return nil
	}
	file, err := s.clientFile()
	if err != nil {
		return err
	}
	set["GOOGLE_APPLICATION_CREDENTIALS"], set["EMU_CREDENTIALS_FILE"] = file, file
	return nil
}

// clientFile gives the file with the credentials of a client that signs a JWT: a copy with the token address of this proxy,
// in a folder of its own that removeClientFile takes away. It leads to the vendor's address only where the proxy stands
// before that. It is empty when the client has no such file.
func (s *session) clientFile() (string, error) {
	call := s.folder.SignIn.JWT
	if call == nil || s.creds == nil || s.creds.JWT == nil || s.creds.JWT.CredentialsFile == "" {
		return "", nil
	}
	tokenURL := cmp.Or(s.public, s.URL()) + call.Path
	if s.leadsToTheVendor() {
		tokenURL = call.TokenURL
	}
	var err error
	if s.clientDir, err = os.MkdirTemp("", "harness-client-"); err != nil { // with the mode 0700
		return "", err
	}
	return s.creds.WriteClientFile(s.clientDir, tokenURL)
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
