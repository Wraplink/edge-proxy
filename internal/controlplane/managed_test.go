package controlplane

import (
 "testing"
 "github.com/Wraplink/edge-proxy/internal/policy"
)
func TestManagedDomains(t *testing.T){
 rules,err:=DecodeManagedDomains([]byte(`{"schemaVersion":2,"domains":[{"domain":"blocked.example","enabled":true,"mode":"BLOCK"},{"domain":"disabled.example","enabled":false,"mode":"BLOCK"},{"domain":"allowed.example","enabled":true,"mode":"FULL_ROUTE","overrideIp":"192.0.2.1"}]}`))
 if err!=nil{t.Fatal(err)}
 e,err:=policy.New(rules);if err!=nil{t.Fatal(err)}
 for host,want:=range map[string]policy.Action{"blocked.example":policy.Rejected,"disabled.example":policy.Normal,"allowed.example":policy.Route,"unknown.example":policy.Normal}{
  r,err:=e.Evaluate(host);if err!=nil||r.Action!=want||r.IP!=""{t.Fatalf("%s: %+v %v",host,r,err)}
 }
}
func TestLegacyWildcard(t *testing.T){
 rules,err:=DecodeLegacyBlocks([]byte(`{"revision":3,"domains":[{"domain":"*.example.com","mode":"block"},{"domain":"allowed.net","mode":"normal"}]}`))
 if err!=nil{t.Fatal(err)}
 e,err:=policy.New(rules);if err!=nil{t.Fatal(err)}
 for host,want:=range map[string]policy.Action{"api.example.com":policy.Rejected,"deep.api.example.com":policy.Rejected,"example.com":policy.Normal,"notexample.com":policy.Normal,"allowed.net":policy.Normal}{
  r,err:=e.Evaluate(host);if err!=nil||r.Action!=want{t.Fatalf("%s: %+v %v",host,r,err)}
 }
}
func TestInvalidSnapshots(t *testing.T){
 for _,body:=range []string{`{}`,`{"schemaVersion":2,"domains":null}`,`{"schemaVersion":2,"domains":[{"domain":"example.com","enabled":true,"mode":"UNKNOWN"}]}`}{
  if _,err:=DecodeManagedDomains([]byte(body));err==nil{t.Fatalf("accepted %s",body)}
 }
}

func TestProxyScopes(t *testing.T){
 rules,err:=DecodeLegacyBlocks([]byte(`{"revision":4,"domains":[{"domain":"global.example","mode":"block"},{"domain":"gaming.example","mode":"block","connection_modes":["gaming"]},{"domain":"developer.example","mode":"block","connection_modes":["developer"]},{"domain":"proxy.example","mode":"block","connection_modes":["proxy"]},{"domain":"mixed.example","mode":"block","connection_modes":["gaming","proxy"]}]}`))
 if err!=nil{t.Fatal(err)}
 e,err:=policy.New(rules);if err!=nil{t.Fatal(err)}
 for host,want:=range map[string]policy.Action{"global.example":policy.Rejected,"gaming.example":policy.Normal,"developer.example":policy.Normal,"proxy.example":policy.Rejected,"mixed.example":policy.Rejected}{
  r,err:=e.Evaluate(host);if err!=nil||r.Action!=want{t.Fatalf("%s: %+v %v",host,r,err)}
 }
}
