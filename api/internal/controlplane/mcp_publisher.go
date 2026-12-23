package controlplane

import (
	"context"
	"math"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpPublisherCatalog struct {
	Catalog string `json:"catalog" jsonschema:"Catalog slug from list_publisher_catalogs"`
}

type mcpPublisherApp struct {
	mcpPublisherCatalog
	Name string `json:"name" jsonschema:"Unqualified workload name within the catalog"`
}

type mcpPublisherRevision struct {
	mcpPublisherApp
	RevisionID string `json:"revision_id" jsonschema:"Revision UUID from get_publisher_app"`
}

func (s *Server) addPublisherTools(server *mcp.Server) {
	addUserTool(s, server, "list_publisher_catalogs", "List your publisher catalogs.", true,
		func(ctx context.Context, user string, in struct {
			After string `json:"after_slug,omitempty" jsonschema:"Exclusive next_after_slug cursor"`
		}) (any, error) {
			return s.publisherCatalogList(ctx, user, in.After, registryPageSize)
		})
	addUserTool(s, server, "list_publisher_members", "List the members and their email addresses for a publisher catalog.", true,
		func(ctx context.Context, user string, in mcpPublisherCatalog) (any, error) {
			members, err := s.publisherMembers(ctx, user, in.Catalog)
			return map[string]any{"members": members}, err
		})
	addUserTool(s, server, "create_publisher_catalog", "Create a publisher catalog with an available slug and join its team.", false,
		func(ctx context.Context, user string, in catalogCreation) (any, error) {
			apply, err := s.prepareCatalogCreation(user, in.Slug)
			if err != nil {
				return nil, err
			}
			return s.mcpPublisherMutation(ctx, user, "catalog.create", apply)
		})
	addUserTool(s, server, "list_publisher_apps", "List workloads and current revisions in a publisher catalog.", true,
		func(ctx context.Context, user string, in struct {
			mcpPublisherCatalog
			After string `json:"after_name,omitempty" jsonschema:"Exclusive next_after_name cursor including the catalog prefix"`
		}) (any, error) {
			slug, _, err := s.publisherPath(ctx, user, in.Catalog, "")
			if err != nil {
				return nil, err
			}
			return s.registryAppList(ctx, slug, in.After, registryPageSize)
		})
	addUserTool(s, server, "get_publisher_app", "Read a workload's current revision and revision history.", true,
		func(ctx context.Context, user string, in struct {
			mcpPublisherApp
			Before *int64 `json:"before_revision,omitempty" jsonschema:"Exclusive next_before_revision cursor"`
		}) (any, error) {
			_, path, err := s.publisherPath(ctx, user, in.Catalog, in.Name)
			if err != nil {
				return nil, err
			}
			before := int64(math.MaxInt64)
			if in.Before != nil {
				if *in.Before < 1 {
					return nil, problem(400, "invalid_page", "Invalid revision cursor.")
				}
				before = *in.Before
			}
			return s.registryAppHistory(ctx, path, before, registryPageSize)
		})
	addUserTool(s, server, "get_publisher_app_revision", "Read an immutable revision and its original TOML.", true,
		func(ctx context.Context, user string, in mcpPublisherRevision) (any, error) {
			_, path, err := s.publisherPath(ctx, user, in.Catalog, in.Name)
			if err != nil {
				return nil, err
			}
			return s.registryRevision(ctx, path, in.RevisionID)
		})
	addUserTool(s, server, "validate_publisher_app", "Validate publisher TOML and return the normalized definition and digest.", true,
		func(ctx context.Context, user string, in struct {
			mcpPublisherCatalog
			Name     string `json:"name,omitempty" jsonschema:"Existing unqualified workload name for an update"`
			Source   string `json:"source_toml" jsonschema:"TOML definition with explicit public app entries"`
			Expected string `json:"expected_head_revision_id,omitempty" jsonschema:"Current head revision UUID for an update"`
		}) (any, error) {
			if err := s.checkRequestBudget(&s.appDefinitionBudget, user); err != nil {
				return nil, err
			}
			slug, path, err := s.publisherPath(ctx, user, in.Catalog, in.Name)
			if err != nil {
				return nil, err
			}
			return s.validateRegistryDefinition(ctx, in.Source, slug, path, in.Expected)
		})
	addUserTool(s, server, "publish_publisher_app", "Publish a new workload or revision. For an update, supply the workload name and its current head revision ID.", false,
		func(ctx context.Context, user string, in struct {
			mcpPublisherCatalog
			Name     string `json:"name,omitempty" jsonschema:"Existing unqualified workload name for an update"`
			Source   string `json:"source_toml" jsonschema:"TOML definition with explicit public app entries"`
			Expected string `json:"expected_head_revision_id,omitempty" jsonschema:"Current head revision UUID for an update"`
		}) (any, error) {
			if err := s.checkRequestBudget(&s.appDefinitionBudget, user); err != nil {
				return nil, err
			}
			slug, path, err := s.publisherPath(ctx, user, in.Catalog, in.Name)
			if err != nil {
				return nil, err
			}
			create := path == ""
			action := AdminAction("app.publish")
			if create {
				action = "app.create"
			}
			apply, err := s.prepareRegistryPublication(ctx, slug, path, in.Source, in.Expected, false)
			if err != nil {
				return nil, err
			}
			return s.mcpPublisherMutation(ctx, user, action, apply)
		})
	addUserTool(s, server, "retire_publisher_app_revision", "Permanently retire a revision and prevent new assignments.", false,
		func(ctx context.Context, user string, in struct {
			mcpPublisherRevision
			Expected int64 `json:"expected_state_version" jsonschema:"Current lifecycle version of the revision"`
		}) (any, error) {
			slug, path, err := s.publisherPath(ctx, user, in.Catalog, in.Name)
			if err != nil {
				return nil, err
			}
			apply, err := prepareRegistryRetirement(slug, path, in.RevisionID, in.Expected, false)
			if err != nil {
				return nil, err
			}
			return s.mcpPublisherMutation(ctx, user, "app.retire", apply)
		})
}

func (s *Server) mcpPublisherMutation(ctx context.Context, user string, action AdminAction, apply AdminApply) (any, error) {
	change, err := s.applyAuditedMutation(ctx, UserIdentity{ID: user}, action, false, apply)
	return change.Body, err
}
