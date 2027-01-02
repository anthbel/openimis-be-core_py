from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.utils.translation import gettext as _

from core.apps import CoreConfig
from core.models import Role, RoleRight, User, UserRole


def check_role_unique_name(name, uuid=None):
    query = Role.objects.filter(name=name, validity_to__isnull=True)
    if query.exists() and (not uuid or query.get().uuid != uuid):
        return [{"message": "Role code %s already exists" % name}]
    return []


def rights_of_roles(**roles):
    """The rights given by the roles that match the filters."""
    return set(
        RoleRight.objects.filter(
            *RoleRight.filter_validity(), role__in=Role.objects.filter(**roles)
        ).values_list("right_id", flat=True)
    )


def _roles_held(i_user):
    return UserRole.objects.filter(*UserRole.filter_validity(), user=i_user).values("role_id")


def _administers_roles(user):
    return user.has_perms(CoreConfig.gql_mutation_update_roles_perms)


def check_account_manageable(caller, user=None, i_user=None):
    """Refuse `caller` the change of an account that can do more than they can hand out.

    A superuser changes every account. Another caller needs the right to update users, and changes neither a superuser
    nor a technical account. Without the right to update roles, they change only accounts whose rights they all hold.
    """
    if caller.is_superuser:
        return
    if not caller.has_perms(CoreConfig.gql_mutation_update_users_perms):
        raise PermissionDenied(_("unauthorized"))
    i_user = i_user or user.i_user
    accounts = Q(i_user=i_user) if i_user else Q(pk=user.pk)
    if (
        User.objects.filter(accounts, Q(is_superuser=True) | Q(t_user__isnull=False)).exists()
        or not _administers_roles(caller) and not rights_of_roles(id__in=_roles_held(i_user)) <= set(caller.rights)
    ):
        raise PermissionDenied(
            _("This account is a superuser or a technical account, or has rights you cannot give: you cannot change it")
        )


def check_roles_grantable(caller, role_ids, i_user=None):
    """Refuse `caller` to give `i_user`, None for a new account, a role they cannot hand out.

    The roles the account holds already are kept. A caller who is not a superuser gives no deleted role and, without
    the right to update roles, only roles whose rights they all hold.
    """
    if caller.is_superuser:
        return
    given = set(role_ids)
    if i_user:
        given -= {held["role_id"] for held in _roles_held(i_user)}
    if (
        Role.objects.filter(*Role.filter_validity(), id__in=given).count() < len(given)
        or not _administers_roles(caller) and not rights_of_roles(id__in=given) <= set(caller.rights)
    ):
        raise PermissionDenied(
            _("One of these roles is deleted or has rights you cannot give: you cannot give it to a user")
        )


def check_rights_grantable(caller, rights, role=None):
    """Refuse `caller` to put in `role`, None for a new one, a right that they cannot hand out.

    The rights the role has already are kept. A caller who is not a superuser adds the rights they hold and, with the
    right to update roles, those of the other roles.
    """
    if caller.is_superuser:
        return
    added = set(rights) - set(caller.rights)
    if role:
        added -= rights_of_roles(id=role.id)
    if added and _administers_roles(caller):
        added -= rights_of_roles(validity_to__isnull=True)
    if added:
        raise PermissionDenied(
            _("You cannot give these rights to a role: %(rights)s")
            % {"rights": ", ".join(str(right) for right in sorted(added))}
        )
