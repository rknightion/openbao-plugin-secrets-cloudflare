package cloudflaresecrets

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func pathPermissionGroups(b *cloudflareBackend) *framework.Path {
	return &framework.Path{
		Pattern: "permission-groups",
		Fields: map[string]*framework.FieldSchema{
			"token_type": {
				Type:        framework.TypeString,
				Description: `Cloudflare token context: "account" (default) or "user".`,
				Default:     tokenTypeAccount,
			},
			"name": {
				Type:        framework.TypeString,
				Description: "Optional case-insensitive substring filter applied locally to permission group names.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback:                  withFieldValidator(b.pathPermissionGroupsRead),
				ForwardPerformanceStandby: true,
			},
		},
		HelpSynopsis:    "List Cloudflare API token permission groups for role authoring.",
		HelpDescription: "Queries Cloudflare's permission groups endpoint using the configured parent credential for the selected token_type, returning each group's id, name, scopes, and is_selectable.",
	}
}

func (b *cloudflareBackend) pathPermissionGroupsRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	tokenType := d.Get("token_type").(string)
	if tokenType != tokenTypeAccount && tokenType != tokenTypeUser {
		return logical.ErrorResponse("token_type must be %q or %q", tokenTypeAccount, tokenTypeUser), nil
	}

	config, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, errBackendNotConfigured
	}

	scope := tokenScope{Type: tokenType}
	if scope.Type == tokenTypeAccount {
		scope.AccountID = config.AccountID
	}

	parentToken, err := b.parentCredential(ctx, req.Storage, config, scope.Type)
	if err != nil {
		if errors.Is(err, errOAuthUnavailable) {
			return nil, err
		}
		return logical.ErrorResponse(err.Error()), nil
	}

	groups, err := b.newClient(parentToken).listPermissionGroupSummaries(ctx, scope)
	if err != nil {
		return nil, mintUpstreamError(ctx, fmt.Errorf("error listing cloudflare permission groups: %w", err))
	}

	nameFilter := strings.ToLower(d.Get("name").(string))
	items := make([]map[string]any, 0, len(groups))
	for _, pg := range groups {
		if nameFilter != "" && !strings.Contains(strings.ToLower(pg.Name), nameFilter) {
			continue
		}
		scopes := pg.Scopes
		if scopes == nil {
			scopes = []string{}
		}
		items = append(items, map[string]any{
			"id":            pg.ID,
			"name":          pg.Name,
			"scopes":        scopes,
			"is_selectable": pg.IsSelectable,
		})
	}

	return &logical.Response{
		Data: map[string]any{
			"token_type":        scope.Type,
			"permission_groups": items,
		},
	}, nil
}
