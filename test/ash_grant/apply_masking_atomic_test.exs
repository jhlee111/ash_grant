defmodule AshGrant.Test.AtomicMaskedItem do
  @moduledoc false
  use Ash.Resource,
    domain: AshGrant.Test.AtomicMaskedDomain,
    data_layer: AshPostgres.DataLayer,
    authorizers: [Ash.Policy.Authorizer],
    extensions: [AshGrant]

  postgres do
    table("bulk_test_items")
    repo(AshGrant.TestRepo)
  end

  ash_grant do
    resolver(fn actor, _context ->
      case actor do
        %{permissions: perms} -> perms
        _ -> []
      end
    end)

    resource_name("atomic_masked_item")
    default_policies(true)
    default_field_policies(true)

    scope(:always, true)

    field_group(:public, [:title, :author_id])

    field_group(:masked, [],
      inherits: [:public],
      mask: [:title],
      mask_with: &AshGrant.Test.MaskHelpers.mask_string/2
    )
  end

  attributes do
    uuid_primary_key(:id)
    attribute(:title, :string, public?: true, allow_nil?: false)
    attribute(:author_id, :uuid, public?: true)
    create_timestamp(:inserted_at)
    update_timestamp(:updated_at)
  end

  actions do
    defaults([:read, :destroy, create: :*])

    update :update do
      accept([:title])
    end
  end
end

defmodule AshGrant.Test.AtomicMaskedDomain do
  @moduledoc false
  use Ash.Domain, validate_config_inclusion?: false

  resources do
    resource(AshGrant.Test.AtomicMaskedItem)
  end
end

defmodule AshGrant.ApplyMaskingAtomicTest do
  @moduledoc """
  `ApplyMasking` adds its `after_action` hook only when a field group the actor's
  grants open masks a field (#233). An `after_action` hook on the primary read stops
  Ash from updating the resource atomically, so an unconditional hook took atomic
  updates away from every actor on a resource with a mask.
  """
  use AshGrant.DataCase, async: true

  alias AshGrant.Test.MaskedRecord

  defp hooks(opts) do
    MaskedRecord
    |> Ash.Query.for_read(:read, %{}, opts)
    |> Map.fetch!(:after_action)
  end

  defp actor(perms), do: %{permissions: perms}

  test "no actor adds no hook, authorized or not" do
    assert hooks(authorize?: false) == []
    assert hooks(actor: nil) == []
  end

  test "an actor whose groups mask nothing adds no hook" do
    assert hooks(actor: actor(["maskedrecord:*:read:always:public"])) == []
    # :confidential inherits the masked :sensitive group but unmasks its fields
    assert hooks(actor: actor(["maskedrecord:*:read:always:confidential"])) == []
    # a group-less grant opens every field unmasked
    assert hooks(actor: actor(["maskedrecord:*:read:always"])) == []
  end

  test "an actor with no matching grant adds no hook" do
    assert hooks(actor: actor([])) == []
    assert hooks(actor: actor(["otherresource:*:read:always:sensitive"])) == []
  end

  test "a denied actor adds no hook" do
    assert hooks(
             actor: actor(["maskedrecord:*:read:always:sensitive", "!maskedrecord:*:read:always"])
           ) == []
  end

  test "an actor whose group masks a field gets the hook" do
    assert [_] = hooks(actor: actor(["maskedrecord:*:read:always:sensitive"]))
  end

  test "an instance grant whose group masks a field gets the hook" do
    id = Ash.UUID.generate()
    assert [_] = hooks(actor: actor(["maskedrecord:#{id}:read::sensitive"]))
  end

  test "a masked actor's records are still masked" do
    record =
      MaskedRecord
      |> Ash.Changeset.for_create(:create, %{name: "N", phone: "010-1234"}, authorize?: false)
      |> Ash.create!()

    result =
      MaskedRecord
      |> Ash.read!(actor: actor(["maskedrecord:*:read:always:sensitive"]))
      |> Enum.find(&(&1.id == record.id))

    assert result.phone == "********"
  end

  describe "updates on a resource with a mask (Postgres)" do
    alias AshGrant.Test.AtomicMaskedItem

    # The issue's reproduction: with the hook, the update falls back to the stream
    # strategy, which rebuilds the changeset from the params and drops a forced change.
    test "a forced change survives an update with no actor" do
      author_id = Ash.UUID.generate()

      item =
        AtomicMaskedItem
        |> Ash.Changeset.for_create(:create, %{title: "t"}, authorize?: false)
        |> Ash.create!()

      updated =
        item
        |> Ash.Changeset.for_update(:update, %{}, authorize?: false)
        |> Ash.Changeset.force_change_attribute(:author_id, author_id)
        |> Ash.update!()

      assert updated.author_id == author_id
      assert Ash.get!(AtomicMaskedItem, item.id, authorize?: false).author_id == author_id
    end
  end
end
