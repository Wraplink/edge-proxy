package controlplane

import (
 "encoding/json"
 "errors"
 "fmt"
 "github.com/Wraplink/edge-proxy/internal/policy"
)

// DecodeLegacyBlocks conservatively includes all block rules, including
// mode-scoped blocks, until proxy-specific scopes are supported by backend.
func DecodeLegacyBlocks(body []byte)([]policy.Rule,error){
 var response struct{
  Revision *uint64 `json:"revision"`
  Domains []struct{
   Domain string `json:"domain"`
   Mode string `json:"mode"`
  } `json:"domains"`
 }
 if err:=json.Unmarshal(body,&response);err!=nil{return nil,err}
 if response.Revision==nil || response.Domains==nil{return nil,errors.New("invalid legacy snapshot")}
 rules:=make([]policy.Rule,0)
 for _,d:=range response.Domains{
  switch d.Mode{
  case "block":rules=append(rules,policy.Rule{Domain:d.Domain,Action:policy.Rejected})
  case "normal","hijack","route","specific_ip":
  default:return nil,fmt.Errorf("unknown legacy policy mode %q",d.Mode)
  }
 }
 return rules,nil
}
