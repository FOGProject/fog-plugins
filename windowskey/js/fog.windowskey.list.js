(function($) {
    $.registerListPage({
        order: [
            [0, 'asc']
        ],
        columns: [
            {data: 'mainlink'},
            // Core strips the real key from every list grid. This is the
            // server-built masked value (last five characters).
            {data: 'keymasked'}
        ],
        rowId: 'id',
        columnDefs: [
            {
                responsivePriority: -1,
                targets: 0
            }
        ],
        // The node is 'windowskey' (#108).
        noun: 'Windows key'
    });
})(jQuery);
