package auth

import (
 "context"
 "time"
)

// Maintain renews an authenticated tunnel before its current grant expires.
// The caller must close both sockets when the returned context is canceled.
func Maintain(parent context.Context, initial Grant, renew func(context.Context)(Grant,error))(context.Context,context.CancelFunc){
 ctx,cancel:=context.WithCancel(parent)
 go func(){
  defer cancel()
  grant:=initial
  for {
   remaining:=time.Until(grant.ExpiresAt)
   if remaining<=0{return}
   delay:=remaining/2
   if delay>20*time.Second{delay=20*time.Second}
   timer:=time.NewTimer(delay)
   select{case <-ctx.Done():timer.Stop();return;case <-timer.C:}
   attempt,end:=context.WithDeadline(ctx,grant.ExpiresAt)
   next,err:=renew(attempt)
   end()
   if err!=nil||!next.Allowed||next.UserID!=initial.UserID||next.CredentialID!=initial.CredentialID||!next.ExpiresAt.After(grant.ExpiresAt)||!grant.ExpiresAt.After(time.Now()){return}
   grant=next
  }
 }()
 return ctx,cancel
}
