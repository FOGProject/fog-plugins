(function($) {
    $('#directorygroups-export-table').registerExportTable([
        {data: 'name'},
        {data: 'description', visible: false},
        {data: 'createdBy', visible: false},
        {data: 'createdTime', visible: false},
        {data: 'ou'},
        {data: 'domainID', visible: false},
        {data: 'groupID', visible: false}
    ]);
})(jQuery);
