package main

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type scimUser struct {
	Schemas []string `json:"schemas"`
	ID string `json:"id,omitempty"`
	ExternalID string `json:"externalId"`
	UserName string `json:"userName"`
	Active bool `json:"active"`
	Meta map[string]any `json:"meta,omitempty"`
}
type scimGroup struct {
	Schemas []string `json:"schemas"`
	ID string `json:"id,omitempty"`
	DisplayName string `json:"displayName"`
	OrganizationID string `json:"organizationId"`
	Role string `json:"role"`
	Members []struct{Value string `json:"value"`} `json:"members"`
}

func scimAuth(r *http.Request) bool {
	want:=strings.TrimSpace(os.Getenv("SENTINEL_SCIM_BEARER_TOKEN"))
	raw:=strings.TrimSpace(r.Header.Get("Authorization"))
	if want==""||!strings.HasPrefix(raw,"Bearer "){return false}
	got:=strings.TrimSpace(strings.TrimPrefix(raw,"Bearer "))
	return len(got)==len(want)&&subtle.ConstantTimeCompare([]byte(got),[]byte(want))==1
}

func scimHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request){
		if !scimAuth(r){w.Header().Set("WWW-Authenticate","Bearer");write(w,401,map[string]string{"detail":"SCIM bearer token required"});return}
		path:=strings.TrimSuffix(r.URL.Path,"/")
		switch {
		case path=="/scim/v2/Users"&&r.Method==http.MethodPost:
			var in scimUser;if !decode(w,r,&in){return}
			in.ExternalID=strings.TrimSpace(in.ExternalID);in.UserName=strings.ToLower(strings.TrimSpace(in.UserName))
			if in.ExternalID==""||in.UserName==""{write(w,400,map[string]string{"detail":"externalId (verified SENTINEL identity ID) and userName are required"});return}
			var email string;var verified bool
			err:=s.db.QueryRow(r.Context(),"SELECT email,email_verified FROM oidc_identities WHERE id=$1",in.ExternalID).Scan(&email,&verified)
			if err==pgx.ErrNoRows||!verified||!strings.EqualFold(email,in.UserName){write(w,400,map[string]string{"detail":"externalId must identify an existing verified OIDC identity and userName must match its verified email"});return}
			var orgID string
			// SCIM user creation is an invitation only; org assignment is made by a group.
			if _,err=s.db.Exec(r.Context(),"INSERT INTO scim_group_members(group_id,identity_id) SELECT id,$1 FROM scim_groups WHERE false",in.ExternalID);err!=nil{serverError(w,err);return}
			write(w,201,scimUser{Schemas:[]string{"urn:ietf:params:scim:schemas:core:2.0:User"},ID:in.ExternalID,ExternalID:in.ExternalID,UserName:email,Active:true,Meta:map[string]any{"resourceType":"User","created":time.Now().UTC()}})
			_ = orgID
		case strings.HasPrefix(path,"/scim/v2/Users/")&&r.Method==http.MethodPatch:
			id:=strings.TrimPrefix(path,"/scim/v2/Users/");if id==""{write(w,400,map[string]string{"detail":"user ID required"});return}
			var in struct{Active *bool `json:"active"`};if !decode(w,r,&in){return};if in.Active==nil{write(w,400,map[string]string{"detail":"active is required"});return}
			status:="suspended";if *in.Active{status="active"}
			tag,err:=s.db.Exec(r.Context(),"UPDATE organization_members SET status=$2 WHERE subject=$1",id,status);if err!=nil{serverError(w,err);return}
			if tag.RowsAffected()==0{write(w,404,map[string]string{"detail":"SCIM user has no organization memberships"});return}
			write(w,200,map[string]any{"id":id,"active":*in.Active})
		case path=="/scim/v2/Groups"&&r.Method==http.MethodPost:
			var in scimGroup;if !decode(w,r,&in){return}
			in.ID=clean(in.ID);in.OrganizationID=clean(in.OrganizationID);in.DisplayName=strings.TrimSpace(in.DisplayName);in.Role=strings.TrimSpace(in.Role)
			if in.ID==""||in.OrganizationID==""||in.DisplayName==""{write(w,400,map[string]string{"detail":"id, organizationId and displayName are required"});return}
			if in.Role!="org_admin"&&in.Role!="security_analyst"&&in.Role!="viewer"{write(w,400,map[string]string{"detail":"role must be org_admin, security_analyst or viewer"});return}
			tx,err:=s.db.Begin(r.Context());if err!=nil{serverError(w,err);return};defer tx.Rollback(r.Context())
			_,err=tx.Exec(r.Context(),"INSERT INTO scim_groups(id,organization_id,display_name,role) VALUES($1,$2,$3,$4)",in.ID,in.OrganizationID,in.DisplayName,in.Role)
			if err==nil{for _,m:=range in.Members{identity:=strings.TrimSpace(m.Value);if identity==""{err=pgx.ErrNoRows;break};if _,err=tx.Exec(r.Context(),`INSERT INTO scim_group_members(group_id,identity_id) SELECT $1,id FROM oidc_identities WHERE id=$2 AND email_verified=true`,in.ID,identity);err!=nil{break};if _,err=tx.Exec(r.Context(),`INSERT INTO organization_members(organization_id,subject,role,status) VALUES($1,$2,$3,'active') ON CONFLICT(organization_id,subject) DO UPDATE SET role=EXCLUDED.role,status='active'`,in.OrganizationID,identity,in.Role);err!=nil{break}}}
			if err!=nil{serverError(w,err);return};if err=tx.Commit(r.Context());err!=nil{serverError(w,err);return}
			write(w,201,map[string]any{"schemas":[]string{"urn:ietf:params:scim:schemas:core:2.0:Group"},"id":in.ID,"displayName":in.DisplayName,"organizationId":in.OrganizationID,"role":in.Role,"members":in.Members})
		case strings.HasPrefix(path,"/scim/v2/Groups/")&&r.Method==http.MethodPut:
			id:=strings.TrimPrefix(path,"/scim/v2/Groups/");var in scimGroup;if !decode(w,r,&in){return}
			tx,err:=s.db.Begin(r.Context());if err!=nil{serverError(w,err);return};defer tx.Rollback(r.Context())
			var orgID,role string;if err=tx.QueryRow(r.Context(),"SELECT organization_id,role FROM scim_groups WHERE id=$1 FOR UPDATE",id).Scan(&orgID,&role);err!=nil{write(w,404,map[string]string{"detail":"group not found"});return}
			if _,err=tx.Exec(r.Context(),"DELETE FROM scim_group_members WHERE group_id=$1",id);err==nil{_,err=tx.Exec(r.Context(),"UPDATE organization_members SET status='suspended' WHERE organization_id=$1 AND subject IN (SELECT identity_id FROM scim_group_members WHERE group_id=$2)",orgID,id)}
			if err==nil{for _,m:=range in.Members{identity:=strings.TrimSpace(m.Value);if _,err=tx.Exec(r.Context(),"INSERT INTO scim_group_members(group_id,identity_id) SELECT $1,id FROM oidc_identities WHERE id=$2 AND email_verified=true",id,identity);err!=nil{break};if _,err=tx.Exec(r.Context(),"INSERT INTO organization_members(organization_id,subject,role,status) VALUES($1,$2,$3,'active') ON CONFLICT(organization_id,subject) DO UPDATE SET role=EXCLUDED.role,status='active'",orgID,identity,role);err!=nil{break}}}
			if err!=nil{serverError(w,err);return};if err=tx.Commit(r.Context());err!=nil{serverError(w,err);return};write(w,200,map[string]string{"id":id,"status":"updated"})
		default:
			w.Header().Set("Allow","POST, PATCH, PUT");write(w,405,map[string]string{"detail":"unsupported SCIM operation"})
		}
	}
}

func scimProvisioningEnabled() bool { return strings.TrimSpace(os.Getenv("SENTINEL_SCIM_BEARER_TOKEN"))!="" }
