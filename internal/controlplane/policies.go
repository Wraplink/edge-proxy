package controlplane

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net/http"
 "net/url"
 "time"

 "github.com/Wraplink/edge-proxy/internal/policy"
)

type PolicyClient struct {
 URL string
 Token string
 Store *policy.Store
 TTL time.Duration
}
type policyResponse struct {
 Revision uint64 `json:"revision"`
 Rules []policy.Rule `json:"rules"`
}
func(c PolicyClient) Sync(ctx context.Context)error{
 u,err:=url.Parse(c.URL)
 if err!=nil || u.Scheme!="https" || u.Hostname()=="" || u.User!=nil || u.Fragment!="" || c.Token=="" || c.Store==nil || c.TTL<=0{return errors.New("invalid policy client configuration")}
 client:=&http.Client{Timeout:10*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 req,err:=http.NewRequestWithContext(ctx,http.MethodGet,u.String(),nil);if err!=nil{return err}
 req.Header.Set("Authorization","Bearer "+c.Token)
 req.Header.Set("Accept","application/json")
 resp,err:=client.Do(req);if err!=nil{return err};defer resp.Body.Close()
 if resp.StatusCode!=http.StatusOK{return fmt.Errorf("policy endpoint status %d",resp.StatusCode)}
 const limit=8<<20
 body,err:=io.ReadAll(io.LimitReader(resp.Body,limit+1));if err!=nil{return err}
 if len(body)>limit{return errors.New("policy response too large")}
 var data policyResponse
 if err:=json.Unmarshal(body,&data);err!=nil{return err}
 return c.Store.Replace(data.Revision,data.Rules,c.TTL)
}
// Run refreshes policy until cancellation. Errors never extend snapshot expiry.
func(c PolicyClient) Run(ctx context.Context,interval time.Duration,onError func(error))error{
 if interval<=0 || interval>=c.TTL{return errors.New("refresh interval must be shorter than policy TTL")}
 tick:=time.NewTicker(interval);defer tick.Stop()
 for {
  if ctx.Err()!=nil{return ctx.Err()}
  if err:=c.Sync(ctx);err!=nil && onError!=nil{onError(err)}
  select{case <-ctx.Done():return ctx.Err();case <-tick.C:}
 }
}
