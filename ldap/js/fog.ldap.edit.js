$(function() {
    // ---------------------------------------------------------------
    // GENERAL TAB
    $.registerGeneralTab({
        nameInputSel: '#ldap',
        formSel: '#ldap-general-form'
    });

    // ---------------------------------------------------------------
    // GRANTS TAB
    // One grid per card, each a row-per-mapping list scoped to this
    // server. Read-only, but registered like every other grid so they
    // sort, search and page the same way. select/buttons are off because
    // there is nothing to act on -- the row links are the interaction.
    //
    // Both grids are identical apart from the sub they read, so build
    // them from one config: the pair cannot drift the way two
    // hand-copied blocks would.
    $.each({
        'ldap-grants-roles-table': 'getGrantRoleList',
        'ldap-grants-usergroups-table': 'getGrantUserGroupList'
    }, function(tableId, sub) {
        var grantTable = $('#' + tableId);
        if (!grantTable.length) {
            return;
        }
        grantTable.registerTable(null, {
            columns: [
                {data: 'groupLink'},
                {data: 'grantLink'}
            ],
            order: [[0, 'asc']],
            processing: true,
            serverSide: true,
            select: false,
            buttons: [],
            ajax: {
                url: '../management/index.php?node=ldap'
                    + '&sub=' + sub + '&id=' + Common.id,
                type: 'post'
            }
        });
    });
});
