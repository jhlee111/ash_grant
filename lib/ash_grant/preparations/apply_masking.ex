defmodule AshGrant.Preparations.ApplyMasking do
  @moduledoc """
  Ash Resource Preparation that applies field masking to read results.

  When a field group defines `mask` and `mask_with`, this preparation replaces
  visible field values with masked versions for actors whose field group level
  specifies masking for those fields.

  Masking follows allow-wins semantics: if any of the actor's field groups
  provides unmasked access to a field, the field is not masked.

  ## How It Works

  1. The preparation resolves the actor's grants once. It adds an `after_action` hook
     only when one of the field groups those grants open masks a field. Otherwise the
     query is returned unchanged: an `after_action` hook on the primary read stops Ash
     from updating the resource atomically, so a resource with a mask would otherwise
     lose atomic updates for every actor, `authorize?: false` included (#233)
  2. After records are fetched (but before field restriction), the hook:
     - Resolves the actor's field groups on each record, from RBAC and instance grants.
       A grant's groups unmask a field only on a record where its scope holds;
       elsewhere they can only add masking
     - Determines which fields should be masked (allow-wins)
     - Replaces visible field values with masked values
  3. Ash's `restrict_field_access` then runs, hiding truly forbidden fields
  """

  use Ash.Resource.Preparation

  @impl true
  def prepare(query, _opts, _context) do
    actor = query.context[:private][:actor]
    resource = query.resource

    if actor == nil or not masks_any_field?(resource) do
      query
    else
      add_masking(query, actor, resource)
    end
  end

  defp add_masking(query, actor, resource) do
    context = %{actor: actor, resource: resource, action: query.action, tenant: query.tenant}
    resolver = AshGrant.Info.resolver(resource)
    grants = resolve_permissions(resolver, actor, context)
    match = match_context(resource, query, actor)

    group_sets =
      resolver
      |> AshGrant.Ceiling.permission_sets(actor, context, grants)
      |> Enum.map(&group_source(&1, match))

    if Enum.any?(group_sets, &may_mask?(&1, resource)) do
      Ash.Query.after_action(query, fn _query, results ->
        {:ok, mask_records(results, group_sets, resource, match)}
      end)
    else
      query
    end
  end

  defp masks_any_field?(resource) do
    resource
    |> AshGrant.Info.field_groups()
    |> Enum.any?(&(&1.mask not in [nil, []]))
  end

  # A record's masked fields come only from the groups these grants open, held or
  # mask-only (`record_groups/3`), so a set none of whose groups masks a field can
  # mask nothing on any record.
  defp may_mask?(%{denied?: true}, _resource), do: false

  defp may_mask?(source, resource) do
    (source.rbac ++ Enum.reject(source.instance, &AshGrant.Permission.deny?/1))
    |> grant_groups()
    |> Enum.uniq()
    |> Enum.flat_map(&resolve_group(resource, &1))
    |> Enum.any?(fn {_name, resolved} -> map_size(resolved.masked_fields) > 0 end)
  end

  defp mask_records([], _group_sets, _resource, _match), do: []

  defp mask_records(results, group_sets, resource, match) when is_list(results) do
    {masked, _cache} =
      Enum.map_reduce(results, %{}, fn record, cache ->
        groups_per_set = Enum.map(group_sets, &record_groups(&1, record, match))

        case Map.fetch(cache, groups_per_set) do
          {:ok, masked_fields} ->
            {mask_record(record, masked_fields), cache}

          :error ->
            masked_fields = masked_fields_for(groups_per_set, resource)
            {mask_record(record, masked_fields), Map.put(cache, groups_per_set, masked_fields)}
        end
      end)

    masked
  end

  defp match_context(resource, query, actor) do
    %{
      resource: resource,
      resource_name: AshGrant.Info.resource_name(resource),
      action_name: to_string(query.action.name),
      action_type: query.action.type,
      instance_key: AshGrant.Info.instance_key(resource),
      deny_fields_by_default?: AshGrant.Info.deny_fields_by_default?(resource),
      actor: actor,
      tenant: query.tenant,
      query_context: query.context
    }
  end

  # The per-set inputs that do not depend on the record: the RBAC and instance
  # allow grants that may open groups on a record, and each of their scopes'
  # conditions. A matching RBAC deny settles the set: no group is open.
  defp group_source(permissions, match) do
    permissions = AshGrant.Evaluator.normalize_permissions(permissions)
    rbac_matches = Enum.filter(permissions, &rbac_match?(&1, match))

    if Enum.any?(rbac_matches, &AshGrant.Permission.deny?/1) do
      %{denied?: true}
    else
      instance_grants = Enum.filter(permissions, &instance_match?(&1, match))

      conditions =
        (rbac_matches ++ Enum.reject(instance_grants, &AshGrant.Permission.deny?/1))
        |> Enum.map(& &1.scope)
        |> Enum.uniq()
        |> Map.new(&{&1, scope_condition(&1, match)})

      %{denied?: false, rbac: rbac_matches, instance: instance_grants, conditions: conditions}
    end
  end

  # Computed once per scope, so an undeclared scope logs once per read.
  defp scope_condition(scope, match) do
    case AshGrant.InstanceFilter.condition(scope, match.resource, %{}) do
      condition when is_boolean(condition) ->
        condition

      filter ->
        Ash.Expr.fill_template(filter,
          actor: match.actor,
          tenant: match.tenant,
          context: match.query_context
        )
    end
  end

  defp rbac_match?(perm, match) do
    AshGrant.Permission.matches?(perm, match.resource_name, match.action_name, match.action_type)
  end

  defp instance_match?(perm, match) do
    perm.instance_id != "*" and
      AshGrant.Permission.matches_resource?(perm.resource, match.resource_name) and
      AshGrant.Permission.matches_action?(perm.action, match.action_name, match.action_type)
  end

  # `:unrestricted` when the set shows every field on the record, else
  # `{groups, mask_only_groups}`. A group from a grant whose scope is not known to
  # hold on the record goes in `mask_only_groups`: FieldFilterCheck shows its fields
  # only where the scope holds, so it may mask a field but never unmask one.
  defp record_groups(%{denied?: true}, _record, _match), do: {[], []}

  defp record_groups(source, record, match) do
    record_id = Map.get(record, match.instance_key)

    on_record =
      Enum.filter(
        source.instance,
        &AshGrant.Evaluator.instance_id_names?(match.resource, &1.instance_id, record_id)
      )

    grants =
      if Enum.any?(on_record, &AshGrant.Permission.deny?/1),
        do: source.rbac,
        else: source.rbac ++ on_record

    {held, unsettled} =
      Enum.split_with(grants, &scope_holds?(source.conditions[&1.scope], record, match))

    if not match.deny_fields_by_default? and Enum.any?(held, &is_nil(&1.field_group)) do
      :unrestricted
    else
      {held |> grant_groups() |> Enum.uniq() |> Enum.sort(),
       unsettled |> grant_groups() |> Enum.uniq() |> Enum.sort()}
    end
  end

  defp grant_groups(grants), do: grants |> Enum.map(& &1.field_group) |> Enum.reject(&is_nil/1)

  defp scope_holds?(condition, _record, _match) when is_boolean(condition), do: condition

  defp scope_holds?(condition, record, match) do
    match?(
      {:ok, true},
      Ash.Expr.eval(condition,
        record: record,
        resource: match.resource,
        actor: match.actor,
        tenant: match.tenant,
        unknown_on_unknown_refs?: true
      )
    )
  end

  # A field masked by either the grants or the ceiling stays masked. A set that
  # opens no group (unrestricted, or no visible group field under
  # deny_fields_by_default) has no field to mask.
  defp masked_fields_for(groups_per_set, resource) do
    groups_per_set
    |> Enum.reject(&(&1 in [:unrestricted, {[], []}]))
    |> Enum.map(&resolve_masking(resource, &1))
    |> Enum.reduce(%{}, &Map.merge(&2, &1))
  end

  # Determines which fields should be masked based on allow-wins semantics.
  # A field is masked only if ALL actor field groups that include it also mask it.
  # If ANY group provides unmasked access, the field is not masked. Mask-only
  # groups add masked fields but never provide unmasked access.
  defp resolve_masking(resource, {actor_groups, mask_only_groups}) do
    resolved_groups = Enum.flat_map(actor_groups, &resolve_group(resource, &1))
    resolved_mask_only = Enum.flat_map(mask_only_groups, &resolve_group(resource, &1))

    # Collect all masked fields from all groups
    all_masked =
      (resolved_groups ++ resolved_mask_only)
      |> Enum.flat_map(fn {_name, resolved} -> Map.to_list(resolved.masked_fields) end)
      |> Map.new()

    # Apply allow-wins: if ANY group includes the field WITHOUT masking, remove it
    Enum.reduce(all_masked, %{}, fn {field, mask_fn}, acc ->
      unmasked_by_any_group? =
        Enum.any?(resolved_groups, fn {_name, resolved} ->
          field in resolved.fields and not Map.has_key?(resolved.masked_fields, field)
        end)

      if unmasked_by_any_group? do
        acc
      else
        Map.put(acc, field, mask_fn)
      end
    end)
  end

  defp resolve_group(resource, group_name) do
    case to_existing_group_atom(group_name) do
      {:ok, group_atom} -> resolve_field_group(resource, group_atom)
      :error -> []
    end
  end

  defp resolve_field_group(resource, group_atom) do
    case AshGrant.Info.resolve_field_group(resource, group_atom) do
      nil -> []
      resolved -> [{group_atom, resolved}]
    end
  end

  # Convert a field group name to an existing atom without raising. Unknown
  # group names (e.g. a permission string referencing a group that was never
  # declared) become `:error` and are dropped by `resolve_masking/2` — masking
  # for the remaining, valid groups still applies. A bare `String.to_existing_atom/1`
  # here would raise `ArgumentError`; rescuing it at the function boundary is
  # what previously swallowed the error and silently disabled all masking.
  defp to_existing_group_atom(name) when is_atom(name), do: {:ok, name}

  defp to_existing_group_atom(name) when is_binary(name) do
    {:ok, String.to_existing_atom(name)}
  rescue
    ArgumentError -> :error
  end

  defp to_existing_group_atom(_), do: :error

  defp mask_record(record, masked_fields) do
    Enum.reduce(masked_fields, record, fn {field, mask_fn}, rec ->
      current_value = Map.get(rec, field)

      # Only mask if the field is visible (not ForbiddenField)
      case current_value do
        %Ash.ForbiddenField{} -> rec
        _ -> Map.put(rec, field, mask_fn.(current_value, field))
      end
    end)
  end

  defp resolve_permissions(resolver, actor, context) when is_function(resolver, 2) do
    resolver.(actor, context)
  end

  defp resolve_permissions(resolver, actor, context) when is_atom(resolver) do
    resolver.resolve(actor, context)
  end
end
