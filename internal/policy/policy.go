// Package policy evaluates administrator-defined domain rules.
package policy

import (
 "fmt"
 "net/netip"
 "strings"
)

type Action string
const (
 Normal Action = "normal"
 Hijack Action = "hijack"
 Route Action = "route"
 SpecificIP Action = "specific_ip"
 Rejected Action = "rejected"
)
type Rule struct {
 Domain string
 Action Action
 IP string
}
type Engine struct { rules map[string]Rule }

// Normalize accepts ASCII DNS names (including IDNA A-labels).
func Normalize(name string) (string, error) {
 name = strings.ToLower(strings.TrimSuffix(name, "."))
 if len(name) == 0 || len(name) > 253 { return "", fmt.Errorf("invalid domain") }
 if _, err := netip.ParseAddr(name); err == nil { return "", fmt.Errorf("IP literal not permitted") }
 for _, label := range strings.Split(name, ".") {
  if len(label)==0 || len(label)>63 || label[0]=='-' || label[len(label)-1]=='-' { return "", fmt.Errorf("invalid domain label") }
  for _, c := range label {
   if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') { return "", fmt.Errorf("invalid domain character") }
  }
 }
 return name,nil
}

// New builds an immutable snapshot. Unknown actions and duplicate rules fail validation.
func New(rules []Rule) (*Engine,error) {
 e := &Engine{rules:make(map[string]Rule,len(rules))}
 for _, r := range rules {
  d,err := Normalize(r.Domain); if err != nil { return nil,err }
  switch r.Action {
  case Normal,Hijack,Route,Rejected:
  case SpecificIP:
   if _,err := netip.ParseAddr(r.IP); err != nil { return nil,fmt.Errorf("invalid specific IP for %s",d) }
  default: return nil,fmt.Errorf("unknown action %q",r.Action)
  }
  if _,ok := e.rules[d]; ok { return nil,fmt.Errorf("duplicate domain %s",d) }
  r.Domain=d
  e.rules[d]=r
 }
 return e,nil
}

// Evaluate applies suffix rules at DNS label boundaries. Rejection wins
// over any matching allow rule. The most specific other rule wins.
func (e *Engine) Evaluate(host string) (Rule,error) {
 d,err := Normalize(host); if err != nil { return Rule{Action:Rejected},err }
 if e==nil || e.rules==nil { return Rule{Action:Rejected},fmt.Errorf("policy unavailable") }
 result:=Rule{Domain:d,Action:Normal}
 matched:=false
 for suffix:=d;; {
  if r,ok:=e.rules[suffix]; ok {
   if r.Action==Rejected { return r,nil }
   if !matched { result=r; matched=true }
  }
  i:=strings.IndexByte(suffix,'.'); if i<0 { break }; suffix=suffix[i+1:]
 }
 return result,nil
}
