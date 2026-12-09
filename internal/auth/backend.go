package auth

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "net/url"
 "time"
)

type Backend struct {
 URL, NodeID, Token string
}
type Grant struct {
 UserID string `json:"user_id"`
 CredentialID string `json:"credential_id"`
 Allowed bool `json:"allowed"`
 ExpiresAt time.Time `json:"expires_at"`
}
func(b Backend) Validate(ctx context.Context,user,password string)(Grant,error){
 var grant Grant
 u,err:=url.Parse(b.URL)
 if err!=nil||u.Scheme!="https"||u.Hostname()==""||u.User!=nil||u.Fragment!=""||u.RawQuery!=""||b.Token==""||b.NodeID==""{return grant,errors.New("invalid authentication configuration")}
 if len(user)==0||len(user)>255||len(password)==0||len(password)>255{return grant,errors.New("invalid credentials")}
 body,err:=json.Marshal(struct{
  NodeID string `json:"node_id"`
  Username string `json:"username"`
  Password string `json:"password"`
 }{b.NodeID,user,password});if err!=nil{return grant,err}
 req,err:=http.NewRequestWithContext(ctx,http.MethodPost,u.String(),bytes.NewReader(body));if err!=nil{return grant,err}
 req.Header.Set("Authorization","Bearer "+b.Token)
 req.Header.Set("Content-Type","application/json")
 req.Header.Set("Accept","application/json")
 client:=&http.Client{Timeout:5*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 resp,err:=client.Do(req);if err!=nil{return grant,errors.New("authentication unavailable")};defer resp.Body.Close()
 if resp.StatusCode!=200{return grant,errors.New("authentication denied")}
 const limit=16384
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,limit+1));if err!=nil||len(raw)>limit{return grant,errors.New("invalid authentication response")}
 if err:=json.Unmarshal(raw,&grant);err!=nil{return Grant{},errors.New("invalid authentication response")}
 if !grant.Allowed||grant.UserID==""||grant.CredentialID==""||!grant.ExpiresAt.After(time.Now()){return Grant{},errors.New("access denied")}
 return grant,nil
}
func(b Backend) Authenticate(ctx context.Context,user,password string)bool{
 _,err:=b.Validate(ctx,user,password);return err==nil
}
