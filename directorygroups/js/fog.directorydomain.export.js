(function($) {
    // No bindPwd or joinPwd column: the export strips them (AddDirectoryGroupsAPI).
    $('#directorydomain-export-table').registerExportTable([
        {data: 'name'},
        {data: 'description', visible: false},
        {data: 'createdBy', visible: false},
        {data: 'createdTime', visible: false},
        {data: 'uri'},
        {data: 'bindDN'},
        {data: 'caCert', visible: false},
        {data: 'baseDN'},
        {data: 'ouBase', visible: false},
        {data: 'joinUser', visible: false}
    ]);
})(jQuery);
