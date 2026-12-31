(function($) {
    $.registerListPage({
        order: [
            [0, 'asc']
        ],
        columns: [
            {data: 'mainlink'},
            {data: 'subnets'},
            {data: 'groupLink'}
        ],
        rowId: 'id',
        columnDefs: [
            {
                responsivePriority: -1,
                targets: 0
            }
        ],
        // The node is 'subnetgroup' (#108).
        noun: 'subnet group'
    });
})(jQuery);
