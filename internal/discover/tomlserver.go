// SPDX-License-Identifier: Apache-2.0

package discover

import "strings"

// tomlServer collects the definition of an MCP server from the lines of a TOML
// file, which can spread it over several tables.
type tomlServer struct {
	place       *place
	line        int
	command     string
	args        []string
	url         string
	holdsSecret bool
}

// tomlServers holds the MCP servers of a TOML file in their order.
type tomlServers struct {
	list   []*tomlServer
	byName map[string]*tomlServer
	last   *tomlServer // the one that at returned
	open   *tomlServer // the one whose list of arguments goes on in the next line
}

// at returns the server that a place belongs to, or nil.
func (s *tomlServers) at(p *place, line int) *tomlServer {
	if p == nil || p.server == nil {
		return nil
	}
	if s.last != nil && s.last.place == p.server {
		return s.last // without a look at a name that can be long
	}
	server := s.byName[p.server.key]
	if server == nil {
		server = &tomlServer{place: p.server, line: line}
		if s.byName == nil {
			s.byName = map[string]*tomlServer{}
		}
		s.byName[p.server.key] = server
		s.list = append(s.list, server)
	}
	server.place = p.server
	s.last = server
	return server
}

// set keeps what one pair says about how its server starts. rest is the text of
// the line after the key and its string, if it has one.
func (s *tomlServers) set(server *tomlServer, at *place, value, rest string) {
	if server == nil || at.parent != at.server {
		return
	}
	switch {
	case at.key == "command" && value != "":
		server.command = value
	case at.key == "url" && value != "":
		server.url = value
	case at.key == "args" && strings.HasPrefix(rest, "["):
		s.open = server
		s.continueArguments(rest)
	}
}

// continueArguments adds the strings of a line to an open list of arguments.
func (s *tomlServers) continueArguments(line string) {
	if s.open == nil {
		return
	}
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ']':
			s.open = nil
			return
		case '"', '\'':
			end := closingQuote(line[i+1:], line[i])
			if end < 0 {
				return
			}
			s.open.args = append(s.open.args, unquote(line[i:i+end+2]))
			i += end + 1
		}
	}
}

// foundCredential notes that the server is handed a credential.
func (s *tomlServer) foundCredential() {
	if s != nil {
		s.holdsSecret = true
	}
}

// words returns the command line.
func (s *tomlServer) words() []string {
	if s.command == "" {
		return nil
	}
	return append([]string{s.command}, s.args...)
}
