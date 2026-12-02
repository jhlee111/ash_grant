defmodule AshGrant.MaskingWarningInheritedOwnerTest do
  @moduledoc """
  A `field_group` that masks a field owned by a group it inherits keeps its
  masking: a grant naming the masking group passes the owning group's field
  policy, so the field is visible and masked. The dead-masking warning (#130)
  must not fire for that shape, directly or through a chain of `inherits`.
  """
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  defmodule Domain do
    @moduledoc false
    use Ash.Domain, validate_config_inclusion?: false

    resources do
      allow_unregistered?(true)
    end
  end

  def mask(_value, _field), do: "MASKED"

  # Compiles `body` as the ash_grant field groups of a fresh resource and
  # returns {module, stderr}.
  defp compile_resource(name, field_groups) do
    module = Module.concat(__MODULE__, name)

    stderr =
      capture_io(:stderr, fn ->
        Code.compile_string("""
        defmodule #{inspect(module)} do
          @moduledoc false
          use Ash.Resource,
            domain: AshGrant.MaskingWarningInheritedOwnerTest.Domain,
            validate_domain_inclusion?: false,
            data_layer: Ash.DataLayer.Ets,
            extensions: [AshGrant],
            authorizers: [Ash.Policy.Authorizer]

          ash_grant do
            resolver(fn actor, _ -> actor.permissions end)
            default_policies(true)
            default_field_policies(true)
            resource_name("miorecord")

            scope(:always, true)

            #{field_groups}
          end

          attributes do
            uuid_primary_key(:id)
            attribute(:name, :string, public?: true)
            attribute(:email, :string, public?: true)
          end

          actions do
            defaults([:read, create: :*])
          end
        end
        """)
      end)

    {module, stderr}
  end

  defp read_email(module, group) do
    module
    |> Ash.Changeset.for_create(:create, %{name: "Ada", email: "ada@example.com"})
    |> Ash.create!(authorize?: false)

    module
    |> Ash.read!(actor: %{permissions: ["miorecord:*:read:always:#{group}"]})
    |> hd()
    |> Map.fetch!(:email)
  end

  @mask "mask: [:email], mask_with: &AshGrant.MaskingWarningInheritedOwnerTest.mask/2"

  test "no warning, and the mask applies, when the masking group inherits the owner" do
    {module, stderr} =
      compile_resource(:DirectParent, """
      field_group(:email_only, [:email])
      field_group(:view, [:name], inherits: [:email_only], #{@mask})
      """)

    refute stderr =~ "masks [:email]", "unexpected warning: #{stderr}"
    assert read_email(module, "view") == "MASKED"
  end

  test "no warning, and the mask applies, when the owner is inherited transitively" do
    {module, stderr} =
      compile_resource(:Grandparent, """
      field_group(:email_only, [:email])
      field_group(:basic, [:name], inherits: [:email_only])
      field_group(:view, [], inherits: [:basic], #{@mask})
      """)

    refute stderr =~ "masks [:email]", "unexpected warning: #{stderr}"
    assert read_email(module, "view") == "MASKED"
  end

  test "still warns, and the field is forbidden, when the owner is not inherited" do
    {module, stderr} =
      compile_resource(:UnrelatedOwner, """
      field_group(:email_only, [:email])
      field_group(:view, [:name, :email], #{@mask})
      """)

    assert stderr =~ "masks [:email]", "expected a dead-masking warning: #{stderr}"
    assert %Ash.ForbiddenField{} = read_email(module, "view")
  end
end
