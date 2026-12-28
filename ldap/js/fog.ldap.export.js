(function($) {
    var $table = $('#ldap-export-table');
    $table.registerExportTable([
        {data: 'name'},
        {data: 'description', visible: false},
        {data: 'createdBy', visible: false},
        {data: 'createdTime', visible: false},
        {data: 'address'},
        {data: 'port', visible: false},
        {data: 'searchDN', visible: false},
        {data: 'userNamAttr', visible: false},
        {data: 'grpNamAttr'},
        {data: 'grpMemberAttr', visible: false},
        {data: 'searchScope', visible: false},
        {data: 'bindDN', visible: false},
        // No bindPwd: AddLDAPAPI::stripBindPassword() drops it from the column
        // set (and so from the header row) via LDAP_EXPORT_ITEMS.
        {data: 'grpSearchDN', visible: false},
        {data: 'useGroupMatch', visible: false},
        {data: 'displayNameOn', visible: false},
        {data: 'displayNameAttr', visible: false},
        {data: 'isLdaps', visible: false},
        {data: 'allowapi', visible: false},
        // One entry per header cell. FOGPage::_buildExportColumns() builds
        // the header row from LDAP::$databaseFields minus id (and minus
        // bindPwd, which AddLDAPAPI::stripBindPassword() drops), so adding a
        // field to the model adds a <th> here whether this list follows or
        // not -- and DataTables throws when the counts disagree.
        {data: 'nestedGroups', visible: false},
        {data: 'nestedDepth', visible: false},
        {data: 'tlsVerify', visible: false},
        {data: 'tlsCaCert', visible: false},
        {data: 'kerberos', visible: false},
        {data: 'kerberosRealms', visible: false},
        // The last two: the page has no header for one before the update of
        // the plugin adds its column, and slice() then leaves it out. The
        // update adds them in this order.
        {data: 'domain', visible: false},
        {data: 'otherHosts', visible: false}
    ].slice(0, $table.find('thead th').length));
})(jQuery);
