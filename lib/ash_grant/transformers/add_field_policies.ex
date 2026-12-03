defmodule AshGrant.Transformers.AddFieldPolicies do
  @moduledoc """
  Auto-generates Ash `field_policies` from `field_group` definitions.

  When `default_field_policies: true` is set, generates field policy entries
  for each field group's direct fields using `AshGrant.FieldFilterCheck`.

  Each field group's **direct fields** (not inherited) get a `field_policy` with
  the corresponding `AshGrant.FieldFilterCheck`, a per-record check: a field can
  be visible on the rows a grant's scope or instance ids reach and
  `%Ash.ForbiddenField{}` on the others. Fields in no group get a policy checked by
  `AshGrant.UngroupedFieldCheck`, which shows them unless `deny_fields_by_default`
  is on. A resource with no field group gets this policy too, so an inherited
  `deny_fields_by_default` hides its fields. A `:*` catch-all that always passes
  keeps Ash's field coverage check satisfied.

  The action-wide `AshGrant.FieldCheck` (`AshGrant.field_check/1`) is no longer
  generated. It remains available for hand-written `field_policies`.

  ## Generated Structure

  For field groups:

      field_group :public, [:name, :department]
      field_group :sensitive, [:phone, :address], inherits: [:public]
      field_group :confidential, [:salary, :email], inherits: [:sensitive]

  Generates:

      field_policies do
        field_policy [:name, :department] do
          authorize_if AshGrant.FieldFilterCheck.field_filter_check(:public)
        end

        field_policy [:phone, :address] do
          authorize_if AshGrant.FieldFilterCheck.field_filter_check(:sensitive)
        end

        field_policy [:salary, :email] do
          authorize_if AshGrant.FieldFilterCheck.field_filter_check(:confidential)
        end

        # only when some public, non-key field is in no group, e.g. :notes
        field_policy [:notes] do
          authorize_if {AshGrant.UngroupedFieldCheck, resource: __MODULE__}
        end

        field_policy :* do
          authorize_if always()
        end
      end
  """

  use Spark.Dsl.Transformer

  alias Spark.Dsl.Transformer

  @impl true
  def after?(_), do: true

  @impl true
  def before?(_), do: false

  @impl true
  def transform(dsl_state) do
    default_fp = AshGrant.Info.dsl_default_field_policies(dsl_state)

    dsl_state =
      Spark.Dsl.Transformer.persist(dsl_state, :ash_grant_default_field_policies, default_fp)

    if default_fp do
      add_field_policies(dsl_state, get_field_group_entities(dsl_state))
    else
      {:ok, dsl_state}
    end
  end

  defp add_field_policies(dsl_state, field_groups) do
    # For each field_group, create a field_policy for its DIRECT fields.
    # Deduplicate: when multiple groups use :all (or :all except:), they expand
    # to overlapping attribute lists. Each field must appear in exactly one
    # field_policy to avoid Ash's "all must pass" semantics causing false denials.
    # Earlier groups in DSL order win; later groups get the remaining fields.
    #
    # Filter out fields that are not valid field policy targets (primary keys,
    # private attributes). Ash only allows non-PK, public attributes, calculations,
    # and aggregates in field policies.
    valid_fields = valid_field_policy_targets(dsl_state)
    resource = Transformer.get_persisted(dsl_state, :module)
    owners = field_owners(field_groups, valid_fields)

    {dsl_state, grouped} =
      Enum.reduce(field_groups, {dsl_state, MapSet.new()}, fn fg, {acc, seen} ->
        all_fields = fg.fields || []
        all_fields = Enum.filter(all_fields, &(&1 in valid_fields))
        unique_fields = Enum.reject(all_fields, &MapSet.member?(seen, &1))
        new_seen = MapSet.union(seen, MapSet.new(all_fields))

        warn_if_masking_dead(fg, unique_fields, owners, field_groups, resource)

        if unique_fields != [] do
          field_policy = build_field_policy(fg.name, unique_fields)
          {Transformer.add_entity(acc, [:field_policies], field_policy), new_seen}
        else
          {acc, new_seen}
        end
      end)

    # Ungrouped fields get an explicit policy so deny_fields_by_default, which is
    # resolved at runtime through the domain, can forbid them. It must name the
    # fields: Ash may expand a `:*` policy to every field, grouped ones included.
    # A CanPerform calculation reports only the actor's own permission on a row it
    # can already read, so it stays under the `:*` allow-all.
    ungrouped =
      valid_fields
      |> MapSet.difference(grouped)
      |> MapSet.difference(can_perform_calculations(dsl_state))
      |> Enum.sort()

    dsl_state =
      if ungrouped == [] do
        dsl_state
      else
        Transformer.add_entity(
          dsl_state,
          [:field_policies],
          build_ungrouped_policy(ungrouped, resource)
        )
      end

    # Keep the `:*` allow-all so Ash's field coverage check passes. All policies
    # on a field must pass, so it never widens access.
    catch_all = build_catch_all([:*])
    dsl_state = Transformer.add_entity(dsl_state, [:field_policies], catch_all)

    # Rebuild the field-to-policy cache since CacheFieldPolicies may have
    # already run before our transformer (it belongs to Ash.Policy.Authorizer).
    dsl_state = rebuild_field_policy_cache(dsl_state)

    {:ok, dsl_state}
  end

  # A field_group whose masked fields were claimed by an earlier group (deduped
  # away) can silently lose masking: the field's policy checks the owning group,
  # so an actor holding only the masking group gets %Ash.ForbiddenField{} instead
  # of a masked value. Warn so dead masking isn't mistaken for a missing grant
  # (#130).
  #
  # Not when the owner is a group the masking group inherits (directly or not):
  # a grant naming a group passes the field policy of every group it inherits
  # toward (`Evaluator.field_group_grants/6`), so the field is visible and masked.
  defp warn_if_masking_dead(fg, unique_fields, owners, field_groups, resource) do
    ancestors = ancestors(fg, field_groups)

    dead =
      Enum.reject(fg.mask || [], fn field ->
        field in unique_fields or MapSet.member?(ancestors, Map.get(owners, field))
      end)

    if dead != [] do
      IO.warn(
        """
        AshGrant: field_group :#{fg.name} on #{inspect(resource)} masks #{inspect(dead)},
        but those fields are owned by an earlier field_group (dedup), so masking is
        silently disabled for them and they come back as %Ash.ForbiddenField{}.

        Reorder the field_group so :#{fg.name} claims #{inspect(dead)} first, or use
        non-overlapping fields.
        """,
        []
      )
    end
  end

  # The group whose field policy covers each field: the first group in DSL order
  # that lists it, as in the dedup above.
  defp field_owners(field_groups, valid_fields) do
    Enum.reduce(field_groups, %{}, fn fg, acc ->
      (fg.fields || [])
      |> Enum.filter(&(&1 in valid_fields))
      |> Enum.reduce(acc, &Map.put_new(&2, &1, fg.name))
    end)
  end

  # Every group `fg` inherits from, transitively. Guards against cycles.
  defp ancestors(fg, field_groups) do
    by_name = Map.new(field_groups, &{&1.name, &1})
    collect_ancestors(fg.inherits || [], by_name, MapSet.new())
  end

  defp collect_ancestors([], _by_name, seen), do: seen

  defp collect_ancestors([name | rest], by_name, seen) do
    if MapSet.member?(seen, name) do
      collect_ancestors(rest, by_name, seen)
    else
      parents =
        case Map.get(by_name, name) do
          nil -> []
          parent -> parent.inherits || []
        end

      collect_ancestors(parents ++ rest, by_name, MapSet.put(seen, name))
    end
  end

  defp build_field_policy(group_name, fields) do
    # `ash_field_policy?: true, access_type: :filter` are normally injected by
    # `Ash.Policy.FieldPolicy.transform/1` for checks declared via the field_policy
    # DSL. We build the struct manually (bypassing that transform), so we set them
    # here — without `access_type: :filter` a FilterCheck is treated as
    # non-filterable and Ash raises "partial filter for a field policy".
    opts = [field_group: group_name, ash_field_policy?: true, access_type: :filter]

    %Ash.Policy.FieldPolicy{
      __identifier__: System.unique_integer(),
      fields: fields,
      bypass?: false,
      condition: [],
      policies: [
        %Ash.Policy.Check{
          type: :authorize_if,
          check_module: AshGrant.FieldFilterCheck,
          check: {AshGrant.FieldFilterCheck, opts},
          check_opts: opts
        }
      ]
    }
  end

  defp build_ungrouped_policy(fields, resource) do
    opts = [resource: resource]

    %Ash.Policy.FieldPolicy{
      __identifier__: System.unique_integer(),
      fields: fields,
      bypass?: false,
      condition: [],
      policies: [
        %Ash.Policy.Check{
          type: :authorize_if,
          check_module: AshGrant.UngroupedFieldCheck,
          check: {AshGrant.UngroupedFieldCheck, opts},
          check_opts: opts
        }
      ]
    }
  end

  # Catch-all policy: the given fields pass for anyone with row access
  # (authorize_if always()).
  defp build_catch_all(fields) do
    %Ash.Policy.FieldPolicy{
      __identifier__: System.unique_integer(),
      fields: fields,
      bypass?: false,
      condition: [],
      policies: [
        %Ash.Policy.Check{
          type: :authorize_if,
          check_module: Ash.Policy.Check.Static,
          check: {Ash.Policy.Check.Static, [result: true]},
          check_opts: [result: true]
        }
      ]
    }
  end

  # Rebuild the :fields_to_field_policies persisted cache.
  # This replicates the logic from Ash.Policy.Authorizer.Transformers.CacheFieldPolicies
  # because that transformer runs within the Authorizer extension and may execute
  # before our AshGrant extension transformer adds field policies.
  defp rebuild_field_policy_cache(dsl_state) do
    all_field_policies =
      Transformer.get_entities(dsl_state, [:field_policies])

    # Fields explicitly named by a concrete (non-`:*`) field policy.
    explicit_fields =
      all_field_policies
      |> Enum.flat_map(fn fp -> if fp.fields == [:*], do: [], else: fp.fields end)
      |> MapSet.new()

    # A `:*` catch-all covers the remaining (ungrouped) valid fields. Ash looks
    # the cache up by concrete field name, so `:*` must be expanded here — a
    # literal `:*` key is never matched, which would leave ungrouped fields with
    # no policy and forbidden for everyone.
    ungrouped_fields =
      dsl_state
      |> valid_field_policy_targets()
      |> MapSet.difference(explicit_fields)
      |> MapSet.to_list()

    fields_to_field_policies =
      all_field_policies
      |> Enum.reduce(%{}, fn field_policy, acc ->
        fields = if field_policy.fields == [:*], do: ungrouped_fields, else: field_policy.fields

        Enum.reduce(fields, acc, fn field, acc ->
          Map.update(acc, field, [field_policy], &(&1 ++ [field_policy]))
        end)
      end)

    Transformer.persist(dsl_state, :fields_to_field_policies, fields_to_field_policies)
  end

  defp valid_field_policy_targets(dsl_state) do
    attrs =
      Ash.Resource.Info.attributes(dsl_state)
      |> Enum.filter(fn attr -> attr.public? and not attr.primary_key? end)
      |> Enum.map(& &1.name)

    calcs =
      Ash.Resource.Info.calculations(dsl_state)
      |> Enum.filter(& &1.public?)
      |> Enum.map(& &1.name)

    aggs =
      Ash.Resource.Info.aggregates(dsl_state)
      |> Enum.filter(& &1.public?)
      |> Enum.map(& &1.name)

    MapSet.new(attrs ++ calcs ++ aggs)
  end

  defp can_perform_calculations(dsl_state) do
    dsl_state
    |> Ash.Resource.Info.calculations()
    |> Enum.filter(&match?({AshGrant.Calculation.CanPerform, _opts}, &1.calculation))
    |> MapSet.new(& &1.name)
  end

  defp get_field_group_entities(dsl_state) do
    Transformer.get_entities(dsl_state, [:ash_grant])
    |> Enum.filter(&match?(%AshGrant.Dsl.FieldGroup{}, &1))
  end
end
