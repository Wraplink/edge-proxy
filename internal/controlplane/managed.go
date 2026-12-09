package controlplane

import (
 "encoding/json"
 "errors"
 "fmt"
 "github.com/Wraplink/edge-proxy/internal/policy"
)

// DecodeManagedDomains translates the existing backend schema v2.
// Routing modes all use proxy egress; BLOCK always takes precedence.
func DecodeManagedDomains(body []byte)([]policy.Rule,error){
 var response struct{
  SchemaVersion int `json:"schemaVersion"`
  Domains []struct{
   Domain string `json:"domain"`
   Enabled bool `json:"enabled"`
   Mode string `json:"mode"`
   ConnectionModes []string `json:"connection_modes"`
   OverrideIP *string `json:"overrideIp"`
  } `json:"domains"`
 }
 if err:=json.Unmarshal(body,&response);err!=nil{return nil,err}
 if response.SchemaVersion!=2 || response.Domains==nil{return nil,errors.New("invalid managed domain snapshot")}
 rules:=make([]policy.Rule,0,len(response.Domains))
 for _,d:=range response.Domains{
  if !d.Enabled{continue}
  applies:=len(d.ConnectionModes)==0
  for _,mode:=range d.ConnectionModes{if mode=="proxy"{applies=true}}
  if !applies{continue}
  r:=policy.Rule{Domain:d.Domain}
  switch d.Mode{
  case "BLOCK":r.Action=policy.Rejected
  case "DIRECT":r.Action=policy.Normal
  case "SNI_HIJACK":r.Action=policy.Hijack
  case "FULL_ROUTE":r.Action=policy.Route
  default:return nil,fmt.Errorf("unknown managed domain mode %q",d.Mode)
  }
  // DNS override addresses may identify an edge, not the origin.
  // Never interpret them as proxy upstream destinations.
  rules=append(rules,r)
 }
 if _,err:=policy.New(rules);err!=nil{return nil,err}
 return rules,nil
}
