(function($) {
    $.registerListPage({
        order: [
            [0, 'asc']
        ],
        columns: [
            {data: 'mainlink'},
            {data: 'icon'}
        ],
        rowId: 'id',
        columnDefs: [
            {
                responsivePriority: -1,
                targets: 0
            },
            {
                render: function(data, type, row) {
                    return '<i class="fas fa-'
                        + data
                        + '"></i>';
                },
                targets: 1
            }
        ],
        // The node is 'taskstateedit' (#108).
        noun: 'task state'
    });
})(jQuery);
