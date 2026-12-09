package controlplane

import (
 "encoding/json"
 "errors"
 "fmt"
 "github.com/Wraplink/edge-proxy/internal/policy"
)

// DecodeLegacyBlocks includes global and proxy-scoped block rules only.
func DecodeLegacyBlocks(body []byte)([]policy.Rule,error){
 var response struct{
  Revision *uint64 `json:"revision"`
  Domains []struct{
   Domain string `json:"domain"`
   Mode string `json:"mode"`
   ConnectionModes []string `json:"connection_modes"`
  } `json:"domains"`
 }
 if err:=json.Unmarshal(body,&response);err!=nil{return nil,err}
 if response.Revision==nil || response.Domains==nil{return nil,errors.New("invalid legacy snapshot")}
 rules:=make([]policy.Rule,0)
 for _,d:=range response.Domains{
  applies:=len(d.ConnectionModes)==0
  for _,mode:=range d.ConnectionModes{if mode=="proxy"{applies=true}}
  if !applies{continue}
  switch d.Mode{
  case "block":rules=append(rules,policy.Rule{Domain:d.Domain,Action:policy.Rejected})
  case "normal","hijack","route","specific_ip":
  default:return nil,fmt.Errorf("unknown legacy policy mode %q",d.Mode)
  }
 }
 return rules,nil
}
